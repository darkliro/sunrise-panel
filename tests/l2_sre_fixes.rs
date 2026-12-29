mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use common::{TempDir, fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::blocking::{MAX_BLOCKING_JOBS, run_blocking};
use sunrise_panel::config::Config;
use sunrise_panel::mods::PinnedCatalog;
use sunrise_panel::rbac::Role;
use sunrise_panel::setup_wizard::{SetupOptions, SetupWizard};
use sunrise_panel::state::AppState;
use sunrise_panel::store::{Store, sha256_hex, step_up_fingerprint};
use sunrise_panel::supervisor::ProcessSupervisor;
use sunrise_panel::wire::{
    ActionInput, ActionKind, ActionRequest, ActionTarget, AnnouncementScope,
};
use tower::ServiceExt;

const PORT: u16 = 8137;

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("l2", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn token_prefix(token: &str) -> &str {
    let mut parts = token.split('_');
    parts.next();
    parts.next();
    parts.next().unwrap_or("")
}

fn post_json_req(uri: &str, body: &Value, bearer: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(body.to_string()))
        .expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

async fn post(app: &Router, uri: &str, body: &Value, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, post_json_req(uri, body, bearer)).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

#[allow(clippy::too_many_arguments)]
fn action_body(
    panel: &str,
    action: &str,
    kind: &str,
    target: Value,
    revision: u64,
    idem: &str,
    reason: Option<&str>,
    input: Value,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": panel,
        "action_id": action,
        "kind": kind,
        "target": target,
        "expected_revision": revision,
        "idempotency_key": idem,
        "reason": reason,
        "input": input,
    })
}

fn issue_stepup(
    state: &AppState,
    bearer: &str,
    kind: &str,
    server_id: &str,
    rev: u64,
    resource: &str,
) -> String {
    let fp = step_up_fingerprint(kind, server_id, Some(resource), Some(rev));
    state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(bearer)),
            kind,
            &fp,
            Some(rev),
            180,
        )
        .unwrap()
}

async fn create_backup(
    app: &Router,
    bearer: &str,
    revision: u64,
    idem: &str,
) -> (String, String, u64) {
    let (status, created) = post(
        app,
        "/api/v1/servers/smp-main/backups",
        &json!({
            "label": idem,
            "expected_revision": revision,
            "idempotency_key": idem
        }),
        bearer,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    (
        created["result"]["backup_id"].as_str().unwrap().to_string(),
        created["result"]["manifest_sha256"]
            .as_str()
            .unwrap()
            .to_string(),
        created["new_revision"].as_u64().unwrap(),
    )
}

async fn restore_backup(
    app: &Router,
    state: &AppState,
    bearer: &str,
    backup_id: &str,
    manifest: &str,
    revision: u64,
    idem: &str,
) -> (StatusCode, Value) {
    let (status, preview) = post(
        app,
        "/api/v1/previews",
        &json!({"kind": "backup_restore", "server_id": "smp-main", "backup_id": backup_id}),
        bearer,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let preview_id = preview["preview"]["preview_id"]
        .as_str()
        .unwrap()
        .to_string();
    let preview_sha = preview["preview"]["preview_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let step_up = issue_stepup(
        state,
        bearer,
        "backup_restore",
        "smp-main",
        revision,
        backup_id,
    );
    let restore = action_body(
        "backup.panel",
        "restore",
        "backup_restore",
        json!({"kind": "server", "server_id": "smp-main"}),
        revision,
        idem,
        Some("l2 restore test"),
        json!({
            "kind": "backup_restore",
            "server_id": "smp-main",
            "backup_id": backup_id,
            "confirm_sha256": manifest,
            "preview_id": preview_id,
            "preview_sha256": preview_sha,
        }),
    );
    let mut restore = restore;
    restore["step_up_token"] = json!(step_up);
    post(
        app,
        "/api/v1/panels/backup.panel/actions/restore",
        &restore,
        bearer,
    )
    .await
}

#[tokio::test]
async fn l2_configured_server_dir_routes_backups_restore_and_properties() {
    let dir = TempDir::new("l2-configured-roots");
    let cfg_dir = dir.0.join("cfg");
    let configured_dir = cfg_dir.join("custom-srv");
    let fallback_dir = cfg_dir.join("smp-main");
    std::fs::create_dir_all(&configured_dir).unwrap();
    std::fs::create_dir_all(&fallback_dir).unwrap();
    let cfg_path = cfg_dir.join("panel.toml");
    std::fs::write(
        &cfg_path,
        "data_dir = \"data\"\ndev_mode = false\nfixtures = false\ncatalog_online = false\n\
         server_data_root = \".\"\nconfig_root = \".\"\n\
         [[servers]]\nid = \"smp-main\"\nname = \"SMP Main\"\ndir = \"custom-srv\"\nport = 25565\n",
    )
    .unwrap();
    let cfg = Config::load(cfg_path.to_str().unwrap()).unwrap();
    let state = AppState::new(cfg, "test-build").unwrap();
    assert_eq!(
        state.server_dir("smp-main"),
        std::fs::canonicalize(&configured_dir).unwrap()
    );
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");

    let configured_props = configured_dir.join("server.properties");
    let fallback_props = fallback_dir.join("server.properties");
    let original = "motd=Configured\n";
    std::fs::write(&configured_props, original).unwrap();
    std::fs::write(&fallback_props, "motd=FallbackDecoy\n").unwrap();

    let (backup_id, manifest, rev1) = create_backup(&app, &admin, 1, "l2-configured-create").await;
    let archive_file = cfg_dir
        .join("backups/smp-main")
        .join(&backup_id)
        .join("files/server.properties");
    assert_eq!(std::fs::read_to_string(&archive_file).unwrap(), original);
    assert!(!configured_dir.join("backups").exists());

    std::fs::write(&configured_props, "motd=Changed\n").unwrap();
    std::fs::write(&fallback_props, "motd=FallbackChanged\n").unwrap();
    let (status, resp) = restore_backup(
        &app,
        &state,
        &admin,
        &backup_id,
        &manifest,
        rev1,
        "l2-configured-restore",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        std::fs::read_to_string(&configured_props).unwrap(),
        original
    );
    assert_eq!(
        std::fs::read_to_string(&fallback_props).unwrap(),
        "motd=FallbackChanged\n"
    );
    let pre_snapshot = resp["result"]["pre_change_snapshot_id"].as_str().unwrap();
    let pre_file = cfg_dir
        .join("backups/smp-main")
        .join(pre_snapshot)
        .join("files/server.properties");
    assert_eq!(
        std::fs::read_to_string(&pre_file).unwrap(),
        "motd=Changed\n"
    );

    let view = state.server_properties_view("smp-main").unwrap();
    assert_eq!(
        view["path"].as_str().unwrap(),
        configured_props.display().to_string()
    );
    let base_sha = view["base_sha256"].as_str().unwrap().to_string();
    let rev = state.revision_for("config:smp-main:server.properties");
    let step_up = issue_stepup(
        &state,
        &admin,
        "server_properties_apply",
        "smp-main",
        rev,
        "server.properties",
    );
    let (status, out) = post(
        &app,
        "/api/v1/servers/smp-main/config/properties",
        &json!({
            "content": "motd=Applied\n",
            "base_sha256": base_sha,
            "reason": "l2 configured properties",
            "expected_revision": rev,
            "idempotency_key": "l2-configured-props",
            "step_up_token": step_up,
        }),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        std::fs::read_to_string(&configured_props).unwrap(),
        "motd=Applied\n"
    );
    assert_eq!(
        std::fs::read_to_string(&fallback_props).unwrap(),
        "motd=FallbackChanged\n"
    );
}

#[tokio::test]
async fn l2_wizard_layout_backup_restore_excludes_panel_paths() {
    let dir = TempDir::new("l2-wizard-layout");
    let target = dir.0.join("server");
    let data_dir = target.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(target.join("world")).unwrap();
    let panel_toml_path = target.join("panel.toml");
    let panel_toml = "data_dir = \"data\"\ndev_mode = false\nfixtures = false\ncatalog_online = false\n\
         server_data_root = \"data\"\nconfig_root = \".\"\nserver_binary_allowlist = [\".\"]\n\
         [[servers]]\nid = \"smp-main\"\nname = \"SMP Main\"\ndir = \".\"\nport = 25565\n";
    std::fs::write(&panel_toml_path, panel_toml).unwrap();
    let legacy_sentinel = data_dir.join("backups").join("legacy.txt");
    std::fs::create_dir_all(legacy_sentinel.parent().unwrap()).unwrap();
    std::fs::write(&legacy_sentinel, "legacy-panel-backup").unwrap();
    let world_file = target.join("world").join("level.dat");
    std::fs::write(&world_file, "original-world").unwrap();
    std::fs::write(target.join("server.properties"), "motd=Original\n").unwrap();

    let cfg = Config::load(panel_toml_path.to_str().unwrap()).unwrap();
    let state = AppState::new(cfg, "test-build").unwrap();
    assert_eq!(
        state.server_dir("smp-main"),
        std::fs::canonicalize(&target).unwrap()
    );
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");

    let (backup_id, manifest, rev1) =
        create_backup(&app, &admin, 1, "l2-wizard-layout-create").await;
    let backup_dir = data_dir.join("backups/smp-main").join(&backup_id);
    let backup_files = backup_dir.join("files");
    assert!(backup_files.join("world/level.dat").is_file());
    assert!(
        !backup_files.join("data").exists(),
        "backup must not include panel data dir"
    );
    assert!(
        !backup_files.join("panel.toml").exists(),
        "backup must not include panel.toml"
    );
    let manifest_raw = std::fs::read_to_string(backup_dir.join("manifest.json")).unwrap();
    assert!(
        !manifest_raw.contains("data/panel.sqlite"),
        "{manifest_raw}"
    );
    assert!(!manifest_raw.contains("data/backups"), "{manifest_raw}");
    assert!(!manifest_raw.contains("panel.toml"), "{manifest_raw}");

    let (post_token, _) = state
        .store
        .issue_scoped_token("post-backup-marker", "admin", "network", "", 3600)
        .unwrap();
    std::fs::write(&panel_toml_path, format!("{panel_toml}# post-backup\n")).unwrap();
    let post_sentinel = data_dir.join("backups").join("post-backup.txt");
    std::fs::write(&post_sentinel, "post-backup").unwrap();
    std::fs::write(&world_file, "changed-world").unwrap();
    let extra_world = target.join("world").join("extra.dat");
    std::fs::write(&extra_world, "extra").unwrap();

    let (status, resp) = restore_backup(
        &app,
        &state,
        &admin,
        &backup_id,
        &manifest,
        rev1,
        "l2-wizard-layout-restore",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        std::fs::read_to_string(&world_file).unwrap(),
        "original-world"
    );
    assert!(!extra_world.exists(), "restore should prune world extras");
    assert_eq!(
        std::fs::read_to_string(&panel_toml_path).unwrap(),
        format!("{panel_toml}# post-backup\n")
    );
    assert!(data_dir.join("panel.sqlite").is_file());
    assert!(
        state.store.verify_scoped_token(&post_token).is_some(),
        "restore must not roll back panel.sqlite"
    );
    assert!(
        legacy_sentinel.is_file(),
        "restore must not prune data/backups"
    );
    assert!(
        post_sentinel.is_file(),
        "restore must not prune data/backups"
    );
    assert!(
        backup_files.join("world/level.dat").is_file(),
        "restore must not prune backup archives"
    );

    let pre_snapshot = resp["result"]["pre_change_snapshot_id"].as_str().unwrap();
    let pre_dir = data_dir.join("backups/smp-main").join(pre_snapshot);
    assert!(pre_dir.join("manifest.json").is_file());
    assert_eq!(
        std::fs::read_to_string(pre_dir.join("files/world/level.dat")).unwrap(),
        "changed-world"
    );
    let pre_manifest = std::fs::read_to_string(pre_dir.join("manifest.json")).unwrap();
    assert!(
        !pre_manifest.contains("data/panel.sqlite"),
        "{pre_manifest}"
    );
    assert!(!pre_manifest.contains("data/backups"), "{pre_manifest}");
    assert!(!pre_manifest.contains("panel.toml"), "{pre_manifest}");
}

#[tokio::test]
async fn l2_backup_restore_stops_restarts_and_rolls_back_without_revision_advance() {
    let (_dir, state) = fixture_state("l2-restore");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let server_root = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(&server_root).unwrap();
    let props = server_root.join("server.properties");
    let original = "# original\nmotd=Original\n";
    std::fs::write(&props, original).unwrap();

    state.supervisor.start("smp-main").unwrap();
    assert!(state.supervisor.is_running("smp-main"));

    let (backup_id, manifest, rev1) = create_backup(&app, &admin, 1, "l2-create-1").await;
    std::fs::write(&props, "# changed\nmotd=Changed\n").unwrap();
    let (status, resp) = restore_backup(
        &app,
        &state,
        &admin,
        &backup_id,
        &manifest,
        rev1,
        "l2-restore-1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(std::fs::read_to_string(&props).unwrap(), original);
    assert!(
        state.supervisor.is_running("smp-main"),
        "running server must be restarted after restore"
    );
    let pre_snapshot = resp["result"]["pre_change_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pre_file = state
        .server_data_root()
        .join("backups/smp-main")
        .join(&pre_snapshot)
        .join("files/server.properties");
    assert_eq!(
        std::fs::read_to_string(&pre_file).unwrap(),
        "# changed\nmotd=Changed\n"
    );

    let rev_after_restore = resp["new_revision"].as_u64().unwrap();
    let (backup2, manifest2, rev2) =
        create_backup(&app, &admin, rev_after_restore, "l2-create-2").await;

    // Fault injection: make the restore destination a directory so apply fails
    // after pre-snapshot and server stop. State/revision must not advance.
    std::fs::remove_file(&props).unwrap();
    std::fs::create_dir_all(&props).unwrap();
    std::fs::write(props.join("keep.txt"), b"keep").unwrap();

    let (status, failed) = restore_backup(
        &app,
        &state,
        &admin,
        &backup2,
        &manifest2,
        rev2,
        "l2-restore-2",
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{failed}");
    assert_eq!(state.revision_for("backups:smp-main"), rev2);
    assert!(props.is_dir());
    assert_eq!(std::fs::read(props.join("keep.txt")).unwrap(), b"keep");
    let (status, list) = {
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/servers/smp-main/backups")
            .header("host", "127.0.0.1")
            .header(AUTHORIZATION, format!("Bearer {admin}"))
            .body(Body::empty())
            .unwrap();
        let mut req = req;
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
        let (status, _, text) = send(&app, req).await;
        (
            status,
            serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)),
        )
    };
    assert_eq!(status, StatusCode::OK, "{list}");
    let backup = list["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["backup_id"] == backup2.as_str())
        .unwrap();
    assert_eq!(backup["status"], "available");
    assert!(
        state.supervisor.is_running("smp-main"),
        "server must be restarted after failed restore rollback"
    );
}

#[tokio::test]
async fn l2_blocking_semaphore_is_bounded_and_times_out() {
    let active = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..(MAX_BLOCKING_JOBS * 2) {
        let active = active.clone();
        let max_seen = max_seen.clone();
        handles.push(tokio::spawn(async move {
            run_blocking(Duration::from_secs(5), move || {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(current, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(35));
                active.fetch_sub(1, Ordering::SeqCst);
                current
            })
            .await
            .unwrap()
        }));
    }
    for handle in handles {
        assert!(handle.await.unwrap() >= 1);
    }
    let peak = max_seen.load(Ordering::SeqCst);
    assert!((2..=MAX_BLOCKING_JOBS).contains(&peak), "peak={peak}");

    let started = std::time::Instant::now();
    let timed_out = run_blocking(Duration::from_millis(50), || {
        std::thread::sleep(Duration::from_millis(300));
        1
    })
    .await;
    assert!(timed_out.is_err());
    assert!(started.elapsed() < Duration::from_millis(250));
}

#[tokio::test]
async fn l2_catalog_endpoints_work_off_async_runtime() {
    let (_dir, state) = fixture_state("l2-catalog");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/catalog/mods")
        .header("host", "127.0.0.1")
        .header(AUTHORIZATION, format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let mut req = req;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert!(v["mods"].is_array());

    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/catalog/icon/missing-project")
        .header("host", "127.0.0.1")
        .header(AUTHORIZATION, format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let mut req = req;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// Setup wizard helpers.

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

fn origin() -> String {
    format!("http://127.0.0.1:{PORT}")
}

fn new_wizard(options: SetupOptions) -> (Arc<SetupWizard>, Router, String) {
    let wizard = Arc::new(SetupWizard::with_options(options));
    let router = wizard.clone().router();
    let token = wizard.issue_bootstrap_token().unwrap();
    (wizard, router, token)
}

async fn send_wiz(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 32 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

async fn bootstrap(app: &Router, token: &str) -> (String, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/bootstrap")
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/json")
        .body(Body::from(json!({"token": token}).to_string()))
        .unwrap();
    let (status, headers, body) = send_wiz(app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let set = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie = set.split(';').next().unwrap().to_string();
    let v: Value = serde_json::from_str(&body).unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf)
}

fn wiz_post_req(path: &str, cookie: &str, csrf: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .header("x-sunrise-csrf", csrf)
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn wiz_post(
    app: &Router,
    cookie: &str,
    csrf: &str,
    path: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, text) = send_wiz(app, wiz_post_req(path, cookie, csrf, body)).await;
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, headers, value)
}

async fn advance_to_step4(app: &Router, cookie: &str, csrf: &str, plugins: Value) {
    let (status, _, v) = wiz_post(
        app,
        cookie,
        csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = wiz_post(
        app,
        cookie,
        csrf,
        "/api/setup/step/2",
        json!({"plugins": plugins, "enable_datapacks": false, "enable_resource_packs": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = wiz_post(
        app,
        cookie,
        csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "seed": "12345", "gamemode": "survival", "difficulty": "normal", "level_name": "overworld"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = wiz_post(
        app,
        cookie,
        csrf,
        "/api/setup/step/4",
        json!({
            "server_name": "L2 Server",
            "port": 25565,
            "max_players": 15,
            "online_mode": false,
            "panel_enabled": true,
            "panel_port": 8130,
            "panel_auth_mode": "token"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

fn custom_catalog(artifact: &[u8], id: &str) -> PinnedCatalog {
    let sha = sha256_hex(artifact);
    let raw = json!({
        "schema_version": 1,
        "plugins": [{
            "id": id,
            "name": "L2 Test Mod",
            "version": "0.1.0",
            "sha256": sha,
            "api": "0.2"
        }]
    });
    PinnedCatalog::load_from_str(&raw.to_string()).unwrap()
}

async fn wait_job_done(app: &Router, cookie: &str, csrf: &str, job: &str) -> Value {
    let path = format!("/wizard/provision-progress?job={job}");
    let mut last = Value::Null;
    for _ in 0..600 {
        let req = Request::builder()
            .method("GET")
            .uri(&path)
            .header("host", host())
            .header("origin", origin())
            .header("cookie", cookie)
            .header("x-sunrise-csrf", csrf)
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send_wiz(app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        last = serde_json::from_str(&body).unwrap();
        if last["done"].as_bool() == Some(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    last
}

#[tokio::test]
async fn l2_wizard_complete_waits_for_fetch_and_binds_session() {
    let artifact = b"l2-complete-artifact";
    let catalog = custom_catalog(artifact, "l2-mod");
    let dir = TempDir::new("l2-complete");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("l2-mod.smod"), artifact).unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = catalog;
    opts.offline_catalog_dir = Some(offline);
    opts.completion_grace_ms = 500;
    let (wizard, app, token) = new_wizard(opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step4(&app, &cookie, &csrf, json!(["l2-mod"])).await;
    let target = dir.0.join("out");
    let (status, _, v) = wiz_post(
        &app,
        &cookie,
        &csrf,
        "/wizard/provision-start",
        json!({"target_dir": target.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let job = v["job"].as_str().unwrap().to_string();
    let last = wait_job_done(&app, &cookie, &csrf, &job).await;
    assert_eq!(last["status"], "complete", "{last}");

    let waiter = {
        let wizard = wizard.clone();
        tokio::spawn(async move { wizard.wait_finished().await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !waiter.is_finished(),
        "wizard must wait for /wizard/complete or grace before shutting down"
    );

    // Complete requires the bound session cookie.
    let req = Request::builder()
        .method("GET")
        .uri(format!("/wizard/complete?job={job}"))
        .header("host", host())
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_wiz(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A different session cannot complete another session's job.
    let token2 = wizard.issue_bootstrap_token().unwrap();
    let (cookie2, csrf2) = bootstrap(&app, &token2).await;
    let req = Request::builder()
        .method("GET")
        .uri(format!("/wizard/complete?job={job}"))
        .header("host", host())
        .header("cookie", &cookie2)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_wiz(&app, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let _ = csrf2;

    let req = Request::builder()
        .method("GET")
        .uri(format!("/wizard/complete?job={job}"))
        .header("host", host())
        .header("origin", origin())
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, html) = send_wiz(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let finished = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter should finish after complete fetched")
        .unwrap();
    assert!(finished.is_some());
}

#[tokio::test]
async fn l2_wizard_grace_and_cancel_and_active_job_rejection() {
    let artifact = vec![b'a'; 16 * 1024 * 1024];
    let catalog = custom_catalog(&artifact, "l2-big");
    let dir = TempDir::new("l2-cancel");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("l2-big.smod"), &artifact).unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = catalog.clone();
    opts.offline_catalog_dir = Some(offline.clone());
    opts.completion_grace_ms = 80;
    let (wizard, app, token) = new_wizard(opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step4(&app, &cookie, &csrf, json!(["l2-big"])).await;

    // Start an async job, then immediately reject a concurrent sync step5 call.
    let target_a = dir.0.join("out-a");
    let (status, _, v) = wiz_post(
        &app,
        &cookie,
        &csrf,
        "/wizard/provision-start",
        json!({"target_dir": target_a.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let job = v["job"].as_str().unwrap().to_string();
    let target_b = dir.0.join("out-b");
    let (status, _, reject) = wiz_post(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/5",
        json!({"target_dir": target_b.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reject}");
    assert_eq!(reject["code"], "provision_in_progress");
    assert!(!target_b.exists());

    // Cancel signals the worker and joins before removing the session.
    let started = std::time::Instant::now();
    let (status, _, cancelled) =
        wiz_post(&app, &cookie, &csrf, "/api/setup/cancel", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["cancelled"], true);
    assert!(started.elapsed() < Duration::from_secs(5));
    let req = Request::builder()
        .method("GET")
        .uri("/api/setup/state")
        .header("host", host())
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_wiz(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        !target_a.exists(),
        "cancelled provisioning must not leave target"
    );
    let finished = tokio::time::timeout(Duration::from_secs(1), wizard.wait_finished())
        .await
        .expect("cancel must finish immediately");
    assert_eq!(
        finished.as_ref().and_then(|v| v["cancelled"].as_bool()),
        Some(true)
    );

    // Grace window: completion without /wizard/complete fetch shuts down after grace.
    let mut opts2 = SetupOptions::new(PORT, dir.0.join("work2"));
    opts2.catalog = catalog;
    opts2.offline_catalog_dir = Some(offline);
    opts2.completion_grace_ms = 100;
    let (wizard2, app2, token2) = new_wizard(opts2);
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    advance_to_step4(&app2, &cookie2, &csrf2, json!(["l2-big"])).await;
    let target_c = dir.0.join("out-c");
    let (status, _, v) = wiz_post(
        &app2,
        &cookie2,
        &csrf2,
        "/wizard/provision-start",
        json!({"target_dir": target_c.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let job2 = v["job"].as_str().unwrap().to_string();
    let _ = wait_job_done(&app2, &cookie2, &csrf2, &job2).await;
    let started = std::time::Instant::now();
    let finished = tokio::time::timeout(Duration::from_secs(3), wizard2.wait_finished())
        .await
        .expect("grace window should release wait_finished");
    assert!(finished.is_some());
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "waited {:?}",
        started.elapsed()
    );
    let _ = job;
}

#[tokio::test]
async fn l2_wizard_cancel_cleans_scratch_and_target_atomically() {
    let artifact = vec![b'z'; 32 * 1024 * 1024];
    let catalog = custom_catalog(&artifact, "l2-big-cancel");
    let dir = TempDir::new("l2-cancel-atomic");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("l2-big-cancel.smod"), &artifact).unwrap();
    let work = dir.0.join("work");
    let mut opts = SetupOptions::new(PORT, &work);
    opts.catalog = catalog.clone();
    opts.offline_catalog_dir = Some(offline.clone());
    opts.completion_grace_ms = 80;
    let (wizard, app, token) = new_wizard(opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step4(&app, &cookie, &csrf, json!(["l2-big-cancel"])).await;

    let cookie_token = cookie.split_once('=').unwrap().1;
    let session_key = sha256_hex(cookie_token.as_bytes());
    let scratch = work.join("sessions").join(&session_key[..16]);
    std::fs::create_dir_all(scratch.join("world")).unwrap();
    std::fs::write(scratch.join("world/level.dat"), b"scratch").unwrap();

    let target = dir.0.join("out-cancel");
    let (status, _, v) = wiz_post(
        &app,
        &cookie,
        &csrf,
        "/wizard/provision-start",
        json!({"target_dir": target.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let _job = v["job"].as_str().unwrap().to_string();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !scratch.join("world/level.dat").exists() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (status, _, cancelled) =
        wiz_post(&app, &cookie, &csrf, "/api/setup/cancel", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["cancelled"], true);
    assert!(!target.exists(), "cancelled provisioning left target dir");
    assert!(
        !scratch.exists(),
        "cancelled provisioning left session scratch"
    );

    // Cancelling after a target was finalized must not delete it or claim nothing was provisioned.
    let mut opts2 = SetupOptions::new(PORT, dir.0.join("work2"));
    opts2.catalog = catalog;
    opts2.offline_catalog_dir = Some(offline);
    let (wizard2, app2, token2) = new_wizard(opts2);
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    advance_to_step4(&app2, &cookie2, &csrf2, json!(["l2-big-cancel"])).await;
    let target2 = dir.0.join("out-finalized");
    let (status, _, v) = wiz_post(
        &app2,
        &cookie2,
        &csrf2,
        "/wizard/provision-start",
        json!({"target_dir": target2.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let job2 = v["job"].as_str().unwrap().to_string();
    let last = wait_job_done(&app2, &cookie2, &csrf2, &job2).await;
    assert_eq!(last["status"], "complete", "{last}");
    assert!(target2.exists());
    let (status, _, late) = wiz_post(&app2, &cookie2, &csrf2, "/api/setup/cancel", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{late}");
    assert_eq!(late["cancelled"], false, "{late}");
    assert_eq!(late["already_completed"], true, "{late}");
    assert!(
        target2.exists(),
        "cancel after completion must not delete finalized target"
    );
    let _ = wizard2;
    let _ = wizard.wait_finished().await;
}

#[tokio::test]
async fn l2_picker_timeout_and_concurrency_cap() {
    if std::env::var_os("L2_PICKER_CHILD").is_none() {
        let dir = TempDir::new("l2-picker-spawn");
        let bin = dir.0.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let marker = dir.0.join("picker-started");
        let script = bin.join("zenity");
        std::fs::write(
            &script,
            "#!/bin/sh\ntouch \"$L2_PICKER_MARKER\"\nsleep 10\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let exe = std::env::current_exe().unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("l2_picker_timeout_and_concurrency_cap")
            .arg("--nocapture")
            .env("L2_PICKER_CHILD", "1")
            .env("L2_PICKER_MARKER", &marker)
            .env("DISPLAY", ":99")
            .env("PATH", path)
            .env_remove("CI")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let dir = TempDir::new("l2-picker-child");
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.picker_timeout_ms = 150;
    let (_wizard, app, token) = new_wizard(opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    let marker = std::path::PathBuf::from(std::env::var("L2_PICKER_MARKER").unwrap());

    let app1 = app.clone();
    let cookie1 = cookie.clone();
    let csrf1 = csrf.clone();
    let first = tokio::spawn(async move {
        wiz_post(&app1, &cookie1, &csrf1, "/wizard/pick-directory", json!({})).await
    });
    for _ in 0..200 {
        if marker.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(marker.exists(), "fake picker did not start");

    let (status, _, busy) =
        wiz_post(&app, &cookie, &csrf, "/wizard/pick-directory", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{busy}");
    assert_eq!(busy["code"], "picker_busy");

    let started = std::time::Instant::now();
    let (status, _, outcome) = first.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{outcome}");
    assert_eq!(outcome["error"], "picker_timeout", "{outcome}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "picker timeout took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn l2_idempotency_cache_is_bounded_and_bound_to_principal_action_server() {
    let (_dir, state) = fixture_state("l2-idem");
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let admin2 = bearer_token(&state, "admin", "server", "smp-main");

    let mut rev = 1u64;
    let first = |idem: &str, scope_server: &str, rev: u64, msg: &str| ActionRequest {
        schema_version: 1,
        panel_id: "announcements.panel".into(),
        action_id: "send".into(),
        kind: ActionKind::AnnouncementSend,
        target: ActionTarget::Server {
            server_id: scope_server.to_string(),
        },
        expected_revision: rev,
        idempotency_key: idem.to_string(),
        reason: Some("l2 idem".into()),
        step_up_token: None,
        input: ActionInput::AnnouncementSend {
            scope: AnnouncementScope::Server {
                server_id: scope_server.to_string(),
            },
            message: msg.to_string(),
        },
    };

    let principal = sunrise_panel::auth::resolve_principal(
        &state.store,
        &Config::default(),
        "127.0.0.1".parse().unwrap(),
        &{
            let mut h = axum::http::HeaderMap::new();
            h.insert(AUTHORIZATION, format!("Bearer {admin}").parse().unwrap());
            h
        },
    )
    .await
    .unwrap()
    .1;

    let out = state.execute_mutation(&principal, &first("l2-idem-1", "smp-main", rev, "hello"));
    assert_eq!(out.status, 200, "{}", out.body);
    let replay = state.execute_mutation(&principal, &first("l2-idem-1", "smp-main", rev, "hello"));
    assert_eq!(replay.status, 200);
    assert_eq!(replay.body["outcome"], "already_applied");
    let conflict = state.execute_mutation(
        &principal,
        &first("l2-idem-1", "smp-main", rev, "different"),
    );
    assert_eq!(conflict.status, 409);
    assert_eq!(conflict.body["code"], "idempotency_conflict");

    // Same key for another principal/action/server is isolated.
    let other_principal = sunrise_panel::auth::resolve_principal(
        &state.store,
        &Config::default(),
        "127.0.0.1".parse().unwrap(),
        &{
            let mut h = axum::http::HeaderMap::new();
            h.insert(AUTHORIZATION, format!("Bearer {admin2}").parse().unwrap());
            h
        },
    )
    .await
    .unwrap()
    .1;
    let mut req_events = first("l2-idem-1", "events", 1, "hello events");
    req_events.target = ActionTarget::Server {
        server_id: "events".into(),
    };
    let principal_events = sunrise_panel::auth::resolve_principal(
        &state.store,
        &Config::default(),
        "127.0.0.1".parse().unwrap(),
        &{
            let mut h = axum::http::HeaderMap::new();
            h.insert(
                AUTHORIZATION,
                format!("Bearer {admin_events}").parse().unwrap(),
            );
            h
        },
    )
    .await
    .unwrap()
    .1;
    let events_out = state.execute_mutation(&principal_events, &req_events);
    assert_eq!(events_out.status, 200, "{}", events_out.body);
    assert_ne!(events_out.body["outcome"], "already_applied");
    let _ = other_principal;

    // Fill past the cap; cache length must stay bounded.
    rev = 2;
    for i in 0..(sunrise_panel::mutations::MAX_IDEMPOTENCY_ENTRIES + 20) {
        let req = first(
            &format!("l2-cap-{i}"),
            "smp-main",
            rev,
            &format!("message {i}"),
        );
        let out = state.execute_mutation(&principal, &req);
        assert_eq!(out.status, 200, "i={i} {}", out.body);
        rev += 1;
    }
    let len = state.mutations.lock().unwrap().idempotency_cache_len();
    assert!(
        len <= sunrise_panel::mutations::MAX_IDEMPOTENCY_ENTRIES,
        "cache len {len}"
    );
}

#[cfg(unix)]
#[test]
fn l2_supervisor_shutdown_reaps_child_tree() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let dir = TempDir::new("l2-supervisor");
    let root = dir.0.join("server");
    let script = root.join("run.sh");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf 'ready\\n'\nwhile true; do sleep 1; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut binaries = BTreeMap::new();
    binaries.insert("smp-main".to_string(), script.display().to_string());
    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        dev_mode: true,
        fixtures: false,
        catalog_online: false,
        server_binaries: binaries,
        stop_timeout_secs: 1,
        ..Default::default()
    };
    let store = Arc::new(Store::open(&dir.0.join("panel.sqlite")).unwrap());
    let sup = ProcessSupervisor::new(&cfg, root, store);
    sup.start("smp-main").unwrap();
    assert!(sup.pid("smp-main").is_some());
    sup.shutdown_all();
    assert_eq!(
        sup.state("smp-main"),
        sunrise_panel::supervisor::ProcessState::Stopped
    );
    assert!(sup.pid("smp-main").is_none());
    let _ = Path::new(&script);
    let _ = Role::Admin;
}
