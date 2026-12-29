mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{TempDir, fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::config::Config;
use sunrise_panel::store::Store;
use sunrise_panel::supervisor::{
    MAX_CONSOLE_LINES, ProcessState, ProcessSupervisor, SupervisorErrorKind,
};
use sunrise_panel::wire::LifecycleOp;

fn real_config(dir: &TempDir, binary: Option<&Path>) -> Config {
    let mut binaries = BTreeMap::new();
    if let Some(path) = binary {
        binaries.insert("smp-main".to_string(), path.display().to_string());
    }
    Config {
        data_dir: dir.0.display().to_string(),
        dev_mode: true,
        fixtures: false,
        catalog_online: false,
        server_binaries: binaries,
        ..Default::default()
    }
}

fn supervisor(cfg: &Config, dir: &TempDir) -> (Arc<Store>, ProcessSupervisor) {
    let store = Arc::new(Store::open(&dir.0.join("panel.sqlite")).unwrap());
    let sup = ProcessSupervisor::new(cfg, dir.0.join("server"), store.clone());
    (store, sup)
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn wait_until<F: Fn() -> bool>(timeout: Duration, f: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn j2_binary_path_validation_rejects_symlink_escape_and_non_executable() {
    let dir = TempDir::new("j2-validate");
    let root = dir.0.join("server");
    std::fs::create_dir_all(&root).unwrap();
    let outside = dir.0.join("outside-bin");
    let plain = root.join("not-exec");
    let script = root.join("run.sh");
    #[cfg(unix)]
    {
        write_executable(&outside, "#!/bin/sh\nexit 0\n");
        write_executable(&script, "#!/bin/sh\nexit 0\n");
        std::fs::write(&plain, "data").unwrap();
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&outside, "data").unwrap();
        std::fs::write(&script, "data").unwrap();
        std::fs::write(&plain, "data").unwrap();
    }
    let cfg = real_config(&dir, Some(&script));
    let (_store, sup) = supervisor(&cfg, &dir);

    // Direct valid path inside server root.
    assert_eq!(
        sup.validate_binary_path(&script).unwrap(),
        std::fs::canonicalize(&script).unwrap()
    );
    // Outside server root without allowlist -> rejected.
    assert_eq!(
        sup.validate_binary_path(&outside).unwrap_err().kind,
        SupervisorErrorKind::InvalidBinary
    );
    // Directory -> rejected.
    assert_eq!(
        sup.validate_binary_path(&root).unwrap_err().kind,
        SupervisorErrorKind::InvalidBinary
    );
    // Missing -> rejected.
    assert_eq!(
        sup.validate_binary_path(&root.join("missing"))
            .unwrap_err()
            .kind,
        SupervisorErrorKind::InvalidBinary
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Non-executable regular file -> rejected.
        assert_eq!(
            sup.validate_binary_path(&plain).unwrap_err().kind,
            SupervisorErrorKind::InvalidBinary
        );
        // Symlink -> rejected.
        let link = root.join("link.sh");
        std::os::unix::fs::symlink(&script, &link).unwrap();
        assert_eq!(
            sup.validate_binary_path(&link).unwrap_err().kind,
            SupervisorErrorKind::InvalidBinary
        );
        // Symlinked ancestor -> rejected.
        let link_dir = root.join("linkdir");
        std::os::unix::fs::symlink(dir.0.join("server"), &link_dir).unwrap();
        assert_eq!(
            sup.validate_binary_path(&link_dir.join("run.sh"))
                .unwrap_err()
                .kind,
            SupervisorErrorKind::InvalidBinary
        );
        let _ = std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755));
    }

    // Explicit allowlist allows the outside binary.
    let mut allow_cfg = cfg.clone();
    allow_cfg.server_binary_allowlist = vec![dir.0.display().to_string()];
    allow_cfg
        .server_binaries
        .insert("smp-main".into(), outside.display().to_string());
    let (_s2, sup2) = supervisor(&allow_cfg, &dir);
    assert_eq!(
        sup2.validate_binary_path(&outside).unwrap(),
        std::fs::canonicalize(&outside).unwrap()
    );
}

#[test]
fn j2_prod_fails_closed_without_binary_and_fixtures_fallback_is_startup_only() {
    let dir = TempDir::new("j2-failclosed");
    let prod_cfg = real_config(&dir, None);
    let (_store, prod) = supervisor(&prod_cfg, &dir);
    let err = prod.start("smp-main").unwrap_err();
    assert_eq!(err.kind, SupervisorErrorKind::InvalidBinary);
    assert_eq!(prod.state("smp-main"), ProcessState::Stopped);
    assert!(prod.send_console("smp-main", "say hi").is_err());

    // Missing configured file also fails closed in production.
    let missing_cfg = real_config(&dir, Some(&dir.0.join("missing-bin")));
    let (_s2, missing) = supervisor(&missing_cfg, &dir);
    assert_eq!(
        missing.start("smp-main").unwrap_err().kind,
        SupervisorErrorKind::InvalidBinary
    );

    // Fixtures are selected only at startup through Config and provide
    // an explicit simulated fallback when no binary is configured.
    let mut fixture_cfg = real_config(&dir, None);
    fixture_cfg.fixtures = true;
    let (_s3, fixtures) = supervisor(&fixture_cfg, &dir);
    fixtures.start("smp-main").unwrap();
    assert_eq!(fixtures.state("smp-main"), ProcessState::Running);
    assert!(matches!(
        fixtures.start("smp-main").unwrap_err().kind,
        SupervisorErrorKind::Conflict
    ));
    fixtures.stop_graceful("smp-main").unwrap();
    assert_eq!(fixtures.state("smp-main"), ProcessState::Stopped);
    assert!(fixtures.send_console("smp-main", "say hi").is_ok());
}

#[cfg(unix)]
#[test]
fn j2_supervisor_start_stdin_ring_stdout_graceful_stop_kill_and_double_start_guard() {
    let dir = TempDir::new("j2-process");
    let root = dir.0.join("server");
    let script = root.join("run.sh");
    write_executable(
        &script,
        "#!/bin/sh\n\
         printf 'hello from stdout\\n'\n\
         printf 'oops stderr\\n' >&2\n\
         while IFS= read -r line; do\n\
           printf 'ECHO:%s\\n' \"$line\"\n\
           if [ \"$line\" = \"stop\" ]; then exit 0; fi\n\
         done\n",
    );
    let cfg = real_config(&dir, Some(&script));
    let (_store, sup) = supervisor(&cfg, &dir);
    sup.start("smp-main").unwrap();
    assert_eq!(sup.state("smp-main"), ProcessState::Running);
    assert!(matches!(
        sup.start("smp-main").unwrap_err().kind,
        SupervisorErrorKind::Conflict
    ));

    assert!(wait_until(Duration::from_secs(3), || {
        let lines = sup.console_line_texts("smp-main");
        lines.iter().any(|l| l == "hello from stdout") && lines.iter().any(|l| l == "oops stderr")
    }));

    sup.send_console("smp-main", "say hi").unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        sup.console_line_texts("smp-main")
            .iter()
            .any(|l| l == "ECHO:say hi")
    }));
    // Control characters are rejected before reaching the process stdin.
    assert!(sup.send_console("smp-main", "bad\ncmd").is_err());

    // Ring buffer is bounded.
    for i in 0..(MAX_CONSOLE_LINES + 30) {
        sup.send_console("smp-main", &format!("spin-{i}")).unwrap();
    }
    assert!(wait_until(Duration::from_secs(5), || {
        sup.ring_lines("smp-main", MAX_CONSOLE_LINES)
            .iter()
            .any(|l| l.text.contains("spin-528"))
    }));
    assert_eq!(
        sup.ring_lines("smp-main", MAX_CONSOLE_LINES).len(),
        MAX_CONSOLE_LINES
    );

    sup.stop_graceful("smp-main").unwrap();
    assert_eq!(sup.state("smp-main"), ProcessState::Stopped);
    assert!(sup.preflight_console("smp-main").is_err());

    // Kill path on a process that ignores stdin.
    let stubborn = root.join("stubborn.sh");
    write_executable(
        &stubborn,
        "#!/bin/sh\nprintf 'ready\\n'\nwhile true; do sleep 1; done\n",
    );
    let mut cfg2 = cfg.clone();
    cfg2.server_binaries
        .insert("smp-main".into(), stubborn.display().to_string());
    cfg2.stop_timeout_secs = 1;
    let (_s2, sup2) = supervisor(&cfg2, &dir);
    sup2.start("smp-main").unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        sup2.console_line_texts("smp-main")
            .iter()
            .any(|l| l == "ready")
    }));
    assert!(sup2.pid("smp-main").is_some());
    sup2.kill("smp-main").unwrap();
    assert_eq!(sup2.state("smp-main"), ProcessState::Stopped);
    assert!(sup2.pid("smp-main").is_none());

    // Graceful stop bound: a process that ignores stop is killed after timeout.
    sup2.start("smp-main").unwrap();
    let started = Instant::now();
    sup2.stop_graceful("smp-main").unwrap();
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(sup2.state("smp-main"), ProcessState::Stopped);
}

#[cfg(unix)]
fn admin_token(state: &sunrise_panel::state::AppState, parent: &ScenarioParent) -> String {
    let _ = parent;
    let (token, _) = state
        .store
        .issue_scoped_token("j2", "admin", "server", "smp-main", 3600)
        .unwrap();
    token
}

#[cfg(unix)]
struct ScenarioParent;

#[cfg(unix)]
fn post_json_req(uri: &str, body: &Value, bearer: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            41234,
        ))));
    req
}

#[tokio::test]
#[cfg(unix)]
async fn j2_backup_create_real_archive_sha256_and_symlink_rejection() {
    let (_dir, state) = fixture_state("j2-backup");
    let app = router(state.clone());
    let admin = admin_token(&state, &ScenarioParent);
    let server_root = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(server_root.join("world/region")).unwrap();
    std::fs::write(server_root.join("world/level.dat"), b"level-data").unwrap();
    std::fs::write(server_root.join("world/region/r.0.0.mca"), b"region-data").unwrap();
    std::fs::write(server_root.join("server.properties"), b"motd=Hello\n").unwrap();

    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "j2-real",
                "reason": "real archive test",
                "expected_revision": 1,
                "idempotency_key": "j2-backup-real-1"
            }),
            &admin,
        ),
    )
    .await;
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::String(text.clone()));
    assert_eq!(status, StatusCode::OK, "{body}");
    let backup_id = body["result"]["backup_id"].as_str().unwrap().to_string();
    let manifest_sha = body["result"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let archive_sha = body["result"]["archive_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(manifest_sha.len(), 64);
    assert_eq!(archive_sha.len(), 64);
    assert_eq!(body["result"]["file_count"], 3);

    let archive_dir = state
        .server_data_root()
        .join("backups/smp-main")
        .join(&backup_id);
    let manifest_raw = std::fs::read(archive_dir.join("manifest.json")).unwrap();
    assert_eq!(
        sunrise_panel::store::sha256_hex(&manifest_raw),
        manifest_sha
    );
    assert_eq!(
        std::fs::read(archive_dir.join("files/world/level.dat")).unwrap(),
        b"level-data"
    );
    assert_eq!(
        std::fs::read(archive_dir.join("files/world/region/r.0.0.mca")).unwrap(),
        b"region-data"
    );
    assert_eq!(
        std::fs::read_to_string(archive_dir.join("files/server.properties")).unwrap(),
        "motd=Hello\n"
    );
    // No temp dirs left behind.
    let parent = state.server_data_root().join("backups/smp-main");
    for entry in std::fs::read_dir(&parent).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.contains(".tmp-"), "temp archive dir left: {name}");
    }

    // Symlink inside the world rejects the backup.
    let link = server_root.join("world/evil-link");
    std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "symlink",
                "expected_revision": 2,
                "idempotency_key": "j2-backup-symlink-1"
            }),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    std::fs::remove_file(&link).unwrap();

    // Hardlink inside the world rejects the backup.
    let hard = server_root.join("world/hard-link.dat");
    std::fs::hard_link(server_root.join("world/level.dat"), &hard).unwrap();
    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "hardlink",
                "expected_revision": 2,
                "idempotency_key": "j2-backup-hardlink-1"
            }),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    std::fs::remove_file(&hard).unwrap();

    // Per-file size cap (64 MiB) is enforced from metadata before reading.
    let big = server_root.join("world/huge.dat");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(f);
    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "big",
                "expected_revision": 2,
                "idempotency_key": "j2-backup-big-1"
            }),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("cap"), "{text}");
    std::fs::remove_file(&big).unwrap();

    // File count cap (4096) is enforced.
    let many = server_root.join("world/many");
    std::fs::create_dir_all(&many).unwrap();
    for i in 0..=4096 {
        std::fs::write(many.join(format!("f{i}")), b"").unwrap();
    }
    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "many",
                "expected_revision": 2,
                "idempotency_key": "j2-backup-many-1"
            }),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("cap"), "{text}");
}

#[tokio::test]
#[cfg(unix)]
async fn j2_backup_create_rejects_symlinked_world_root() {
    let dir = TempDir::new("j2-backup-root");
    let cfg = common::test_config(&dir, true);
    let state = sunrise_panel::state::AppState::new(cfg, "test-build").unwrap();
    let app = router(state.clone());
    let admin = admin_token(&state, &ScenarioParent);
    let base = state.server_data_root();
    std::fs::create_dir_all(&base).unwrap();
    let outside = dir.0.join("outside-world");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, base.join("smp-main")).unwrap();
    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "escape",
                "expected_revision": 1,
                "idempotency_key": "j2-backup-root-1"
            }),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
}

#[test]
#[cfg(unix)]
fn j2_lifecycle_op_enum_remains_public() {
    // Keep the LifecycleOp contract referenced for cross-platform compilation.
    let _ = LifecycleOp::Start;
}
