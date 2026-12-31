mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::TempDir;
use sunrise_panel::config::{Config, ServerConfig};
use sunrise_panel::server_api::{
    LoopbackClient, discover_api, discover_running_api, parse_loopback_address, pid_is_alive,
    read_api_token,
};
use sunrise_panel::state::AppState;
use sunrise_panel::store::Store;
use sunrise_panel::supervisor::{ProcessState, ProcessSupervisor};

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
fn write_api(server_dir: &Path, address: &str, pid: u32, token: &str) {
    write_private(
        &server_dir.join(".sunrise").join("api.json"),
        &format!("{{\"address\":\"{address}\",\"pid\":{pid},\"token\":\"{token}\"}}"),
    );
}

#[cfg(unix)]
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let pid = child.id();
    let _ = child.wait();
    pid
}

#[cfg(unix)]
fn supervisor_for(dir: &TempDir, server_dir: &Path) -> ProcessSupervisor {
    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        server_data_root: Some(dir.0.display().to_string()),
        config_root: Some(dir.0.display().to_string()),
        catalog_online: false,
        servers: vec![ServerConfig {
            id: "smp-main".into(),
            name: "SMP Main".into(),
            dir: server_dir.display().to_string(),
            binary: None,
            api_url: None,
            api_token_file: None,
            port: Some(25565),
        }],
        ..Default::default()
    };
    let store = Arc::new(Store::open(&dir.0.join("panel.sqlite")).unwrap());
    ProcessSupervisor::new(&cfg, dir.0.join("server"), store)
}

#[cfg(unix)]
#[test]
fn discovery_valid_loopback_and_alive_pid_marks_server_running_and_queries_live_status() {
    let dir = TempDir::new("m1-discover-valid");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let secret = "discovery-secret-token-123456";
    assert!(pid_is_alive(std::process::id()));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    write_api(&srv, &addr.to_string(), std::process::id(), secret);

    let discovered = discover_api(&srv).unwrap().expect("api.json parsed");
    assert_eq!(discovered.address, addr);
    assert_eq!(discovered.pid, std::process::id());
    assert_eq!(discovered.token, secret);
    assert!(!format!("{discovered:?}").contains(secret));
    assert!(discover_running_api(&srv).unwrap().is_some());

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(
            req.contains(&format!("Authorization: Bearer {secret}")),
            "missing bearer token"
        );
        let body = "{\"phase\":\"running\",\"players\":0}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let sup = supervisor_for(&dir, &srv);
    assert_eq!(sup.state("smp-main"), ProcessState::Running);
    assert!(sup.is_running("smp-main"));
    assert_eq!(sup.pid("smp-main"), Some(std::process::id()));
    assert!(matches!(
        sup.start("smp-main").unwrap_err().kind,
        sunrise_panel::supervisor::SupervisorErrorKind::Conflict
    ));
    let live = sup.live_status("smp-main").unwrap();
    assert_eq!(live["phase"], "running");
    let _ = handle.join();

    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        server_data_root: Some(dir.0.display().to_string()),
        config_root: Some(dir.0.display().to_string()),
        catalog_online: false,
        servers: vec![ServerConfig {
            id: "smp-main".into(),
            name: "SMP Main".into(),
            dir: srv.display().to_string(),
            binary: None,
            api_url: None,
            api_token_file: None,
            port: Some(25565),
        }],
        ..Default::default()
    };
    let state = AppState::new(cfg, "test").unwrap();
    assert_eq!(state.server("smp-main").unwrap().status, "running");
}

#[cfg(unix)]
#[test]
fn discovery_dead_pid_stays_stopped() {
    let dir = TempDir::new("m1-discover-stale");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let stale_pid = dead_pid();
    assert!(!pid_is_alive(stale_pid));
    write_api(&srv, "127.0.0.1:8131", stale_pid, "stale-secret-token");

    let parsed = discover_api(&srv).unwrap().expect("file parses");
    assert_eq!(parsed.pid, stale_pid);
    assert!(discover_running_api(&srv).unwrap().is_none());

    let sup = supervisor_for(&dir, &srv);
    assert_eq!(sup.state("smp-main"), ProcessState::Stopped);
    assert!(!sup.is_running("smp-main"));
    assert_eq!(sup.pid("smp-main"), None);
}

#[cfg(unix)]
#[test]
fn discovery_rejects_non_loopback_address() {
    let dir = TempDir::new("m1-discover-nonloopback");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    for bad in [
        "192.168.1.5:8131",
        "127.0.0.2:8131",
        "localhost:8131",
        "http://127.0.0.1:8131",
        "127.0.0.1:0",
    ] {
        write_api(&srv, bad, std::process::id(), "secret-token");
        let err = discover_api(&srv).unwrap_err();
        assert!(!err.contains("secret-token"), "{err}");
        assert!(
            discover_running_api(&srv).is_err() || discover_running_api(&srv).unwrap().is_none()
        );
    }
    assert!(parse_loopback_address("127.0.0.1:8131").is_ok());
}

#[cfg(unix)]
#[test]
fn discovery_rejects_symlink_api_json() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("m1-discover-symlink");
    let srv = dir.0.join("srv");
    let outside = dir.0.join("outside.json");
    std::fs::create_dir_all(srv.join(".sunrise")).unwrap();
    let body = format!(
        "{{\"address\":\"127.0.0.1:8131\",\"pid\":{},\"token\":\"secret-token\"}}",
        std::process::id()
    );
    std::fs::write(&outside, &body).unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = srv.join(".sunrise").join("api.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let err = discover_api(&srv).unwrap_err();
    assert!(err.contains("symlink") || err.contains("refusing"), "{err}");
    assert!(!err.contains("secret-token"), "{err}");
    assert!(discover_running_api(&srv).is_err());

    let sup = supervisor_for(&dir, &srv);
    assert_eq!(sup.state("smp-main"), ProcessState::Stopped);
}

#[cfg(unix)]
#[test]
fn token_file_accepts_json_token_and_raw_text() {
    let dir = TempDir::new("m1-token-formats");
    let srv = dir.0.join("srv");
    std::fs::create_dir_all(&srv).unwrap();

    let json_file = dir.0.join("token.json");
    write_private(
        &json_file,
        "{\"address\":\"127.0.0.1:8131\",\"pid\":1,\"token\":\"json-secret-token\"}",
    );
    assert_eq!(
        read_api_token(&srv, Some(&json_file)).unwrap(),
        "json-secret-token"
    );

    let raw_file = dir.0.join("token.txt");
    write_private(&raw_file, "  raw-secret-token\n");
    assert_eq!(
        read_api_token(&srv, Some(&raw_file)).unwrap(),
        "raw-secret-token"
    );

    // A malformed JSON object still fails closed rather than leaking contents.
    let bad_file = dir.0.join("bad.json");
    write_private(&bad_file, "{\"address\":\"127.0.0.1:8131\"}");
    let err = read_api_token(&srv, Some(&bad_file)).unwrap_err();
    assert!(err.contains("missing token"), "{err}");

    // LoopbackClient::from_server uses api.json address with a raw token file.
    let addr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = addr_listener.local_addr().unwrap();
    write_api(
        &srv,
        &addr.to_string(),
        std::process::id(),
        "json-secret-token",
    );
    let server_cfg = ServerConfig {
        id: "smp-main".into(),
        name: "SMP Main".into(),
        dir: srv.display().to_string(),
        binary: None,
        api_url: None,
        api_token_file: Some(raw_file.display().to_string()),
        port: None,
    };
    let handle = thread::spawn(move || {
        let (mut stream, _) = addr_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("Bearer raw-secret-token"));
        let body = "{\"phase\":\"running\"}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });
    let client = LoopbackClient::from_server(&server_cfg).unwrap();
    assert_eq!(client.addr(), addr);
    assert_eq!(client.status().unwrap()["phase"], "running");
    let _ = handle.join();
}
