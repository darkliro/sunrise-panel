mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axum::http::StatusCode;
use common::{TempDir, router};
use serde_json::json;
use sunrise_panel::config::{Config, ServerConfig};
use sunrise_panel::server_api::{
    parse_live_status, read_proc_rss_bytes, read_server_properties_max_players,
};
use sunrise_panel::state::AppState;
use sunrise_panel::store::Store;
use sunrise_panel::supervisor::ProcessSupervisor;

#[cfg(unix)]
fn write_private(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
fn write_api(server_dir: &Path, address: &str, pid: u32, token: &str) -> std::path::PathBuf {
    let path = server_dir.join(".sunrise").join("api.json");
    write_private(
        &path,
        &format!("{{\"address\":\"{address}\",\"pid\":{pid},\"token\":\"{token}\"}}"),
    );
    path
}

fn read_request(stream: &mut std::net::TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if raw.len() >= pos + 4 + len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

fn write_response(stream: &mut std::net::TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).unwrap();
}

fn real_config(dir: &TempDir, srv: &Path, api_token_file: Option<String>) -> Config {
    Config {
        data_dir: dir.0.join("panel").display().to_string(),
        dev_mode: true,
        fixtures: false,
        catalog_online: false,
        server_data_root: Some(dir.0.display().to_string()),
        config_root: Some(dir.0.display().to_string()),
        servers: vec![ServerConfig {
            id: "smp-main".into(),
            name: "Sunrise SMP".into(),
            dir: srv.display().to_string(),
            binary: None,
            api_url: Some("http://127.0.0.1:1".into()),
            api_token_file,
            port: Some(25565),
        }],
        ..Default::default()
    }
}

#[cfg(unix)]
#[test]
fn live_metrics_and_logs_are_polled_from_real_sunrise_api() {
    let dir = TempDir::new("m2-live-api");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let token = "live-secret-token-123456";
    let api_path = write_api(&srv, &addr.to_string(), std::process::id(), token);

    let status_body = json!({
        "phase": "running",
        "version": "0.1.0",
        "pid": 4242,
        "engine_pid": 4243,
        "sample": {
            "rss_bytes": 485232640u64,
            "pid": 4243,
            "game": {
                "tps": 19.5,
                "max_players": 20,
                "mspt": {"average": 7.25, "p50": 7.0, "p95": 9.0, "p99": 10.0},
                "players": [
                    {"name": "darkliro", "uuid": "0ee62b14-dd1e-4ed6-a276-f8d5433aba97"},
                    {"name": "elyra", "uuid": "1ee62b14-dd1e-4ed6-a276-f8d5433aba97"}
                ]
            }
        }
    })
    .to_string();
    let logs_body = json!({
        "next": 2,
        "lines": [
            "[Server thread/INFO]: Done (1.3s)! For help, type \"help\"",
            "[Server thread/WARN]: Can't keep up!"
        ]
    })
    .to_string();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(
                req.contains(&format!("Authorization: Bearer {token}")),
                "missing bearer token"
            );
            if req.starts_with("GET /api/v1/status") {
                write_response(&mut stream, &status_body);
            } else if req.starts_with("GET /api/v1/logs?since=0") {
                write_response(&mut stream, &logs_body);
            } else {
                panic!("unexpected request: {req}");
            }
        }
    });

    let cfg = real_config(&dir, &srv, Some(api_path.display().to_string()));
    let state = AppState::new(cfg, "test").unwrap();
    assert_eq!(state.server("smp-main").unwrap().status, "running");
    state.poll_live_servers();

    let server = state.server("smp-main").unwrap();
    assert_eq!(server.status, "running");
    assert_eq!(server.online_players, 2);
    assert_eq!(server.max_players, 20);
    let metric = state.latest_metric("smp-main").expect("live metric");
    assert!((metric.tps - 19.5).abs() < 1e-9);
    assert!((metric.mspt - 7.25).abs() < 1e-9);
    assert_eq!(metric.rss_bytes, 485_232_640);
    let logs = state.store.logs_after("smp-main", 0, 10);
    assert!(logs.iter().any(|l| l.message.contains("Done (1.3s)")));
    assert!(logs.iter().any(|l| l.level == "warn"));
    handle.join().unwrap();
}

#[test]
fn live_status_parser_reads_real_payload_and_fallback_files() {
    let payload = json!({
        "phase": "running",
        "version": "0.1.0",
        "sample": {
            "rss_bytes": 1234u64,
            "pid": 99,
            "game": {
                "tps": 20.0,
                "max_players": 40,
                "mspt": {"average": 3.5},
                "players": [{"name": "a"}]
            }
        }
    });
    let live = parse_live_status(&payload).unwrap();
    assert_eq!(live.phase, "running");
    assert_eq!(live.online_players, 1);
    assert_eq!(live.max_players, 40);
    assert_eq!(live.tps, Some(20.0));
    assert_eq!(live.mspt, Some(3.5));
    assert_eq!(live.rss_bytes, Some(1234));
    assert_eq!(live.engine_pid, Some(99));
    assert_eq!(live.version.as_deref(), Some("0.1.0"));

    let dir = TempDir::new("m2-props");
    std::fs::write(dir.0.join("server.properties"), "motd=hi\nmax-players=42\n").unwrap();
    assert_eq!(read_server_properties_max_players(&dir.0), Some(42));
    #[cfg(target_os = "linux")]
    assert!(read_proc_rss_bytes(std::process::id()).is_some());
}

#[cfg(unix)]
#[test]
fn console_command_uses_external_sunrise_api_when_not_spawned() {
    let dir = TempDir::new("m2-console-cmd");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let token = "command-secret-token-123";
    write_api(&srv, &addr.to_string(), std::process::id(), token);

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let req = read_request(&mut stream);
        assert!(req.starts_with("POST /api/v1/command"), "{req}");
        assert!(req.contains(&format!("Authorization: Bearer {token}")));
        assert!(req.contains("\"line\":\"say hello\""), "{req}");
        write_response(&mut stream, "{\"lines\":[\"[Server] hello\"]}");
    });

    let cfg = real_config(&dir, &srv, None);
    let store = Arc::new(Store::open(&dir.0.join("panel.sqlite")).unwrap());
    let sup = ProcessSupervisor::new(&cfg, dir.0.join("server"), store);
    sup.preflight_console("smp-main").unwrap();
    sup.send_console("smp-main", "say hello").unwrap();
    assert!(
        sup.console_line_texts("smp-main")
            .iter()
            .any(|l| l.contains("hello"))
    );
    handle.join().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn console_sse_sends_initial_chunk_from_latest_log_and_heartbeat() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = TempDir::new("m2-console-sse");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(srv.join("logs")).unwrap();
    std::fs::write(
        srv.join("logs").join("latest.log"),
        "[02:00:00] [Server thread/INFO]: external console line\n[02:00:01] [Server thread/WARN]: second line\n",
    )
    .unwrap();
    let cfg = real_config(&dir, &srv, None);
    let state = AppState::new(cfg, "test").unwrap();
    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /api/v1/servers/smp-main/logs/stream?after_seq=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains("event: log") && text.contains("external console line") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("content-type: text/event-stream"));
    assert!(text.contains("event: log"));
    drop(stream);

    // Even when there is no new log after the cursor, the stream flushes an
    // immediate SSE heartbeat comment instead of staying on "connecting".
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /api/v1/servers/smp-main/logs/stream?after_seq=999999 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
        if String::from_utf8_lossy(&buf).contains(": connected") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains(": connected"), "{text}");
    drop(stream);
    server.abort();
}

#[cfg(unix)]
#[test]
fn disk_smods_in_sunrise_mods_and_mods_are_marked_installed() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("m2-disk-mods");
    let srv = dir.0.join("srv");
    let sunrise_mods = srv.join("sunrise-mods");
    let mods = srv.join("mods");
    std::fs::create_dir_all(&sunrise_mods).unwrap();
    std::fs::create_dir_all(&mods).unwrap();
    for name in [
        "sunrise-coreprotect.smod",
        "sunrise-essentials.smod",
        "sunrise-spark-0.1.0.smod",
    ] {
        std::fs::write(sunrise_mods.join(name), b"fake smod").unwrap();
    }
    std::fs::write(mods.join("sunrise-vault.smod"), b"fake smod").unwrap();
    let outside = dir.0.join("outside.smod");
    std::fs::write(&outside, b"tampered").unwrap();
    symlink(&outside, sunrise_mods.join("sunrise-worldguard.smod")).unwrap();

    let cfg = real_config(&dir, &srv, None);
    let state = AppState::new(cfg, "test").unwrap();
    let entries = state.catalog_entries();
    for id in [
        "sunrise-coreprotect",
        "sunrise-essentials",
        "sunrise-spark",
        "sunrise-vault",
    ] {
        let entry = entries
            .iter()
            .find(|e| e.canonical_id == id)
            .unwrap_or_else(|| panic!("missing catalog entry {id}"));
        assert!(entry.installed, "{id} should be installed");
        assert_eq!(entry.installed_servers, vec!["smp-main".to_string()]);
    }
    let worldguard = entries
        .iter()
        .find(|e| e.canonical_id == "sunrise-worldguard")
        .unwrap();
    assert!(!worldguard.installed, "symlinked smod must be ignored");

    let global: Vec<String> = state
        .global_installed_mods()
        .into_iter()
        .map(|(_, m)| m.mod_id)
        .collect();
    for id in [
        "sunrise-coreprotect",
        "sunrise-essentials",
        "sunrise-spark",
        "sunrise-vault",
    ] {
        assert!(global.contains(&id.to_string()), "global missing {id}");
    }
    let view = state.mods_view("smp-main");
    assert_eq!(view.installed.len(), 4);
    assert!(
        view.installed
            .iter()
            .any(|m| m.mod_id == "sunrise-coreprotect")
    );
    assert!(
        view.installed
            .iter()
            .all(|m| m.mod_id != "sunrise-worldguard")
    );
}

#[tokio::test]
async fn plugins_page_marks_disk_installed_plugins_installed() {
    let dir = TempDir::new("m2-plugins-page");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(srv.join("sunrise-mods")).unwrap();
    std::fs::write(
        srv.join("sunrise-mods").join("sunrise-coreprotect.smod"),
        b"fake",
    )
    .unwrap();
    let cfg = real_config(&dir, &srv, None);
    let state = AppState::new(cfg, "test").unwrap();
    let app = router(state);
    let req = common::request("GET", "/plugins?q=sunrise-coreprotect");
    let (status, _, body) = common::send(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("installed"), "{body}");
    assert!(body.contains("smp-main"), "{body}");
}
