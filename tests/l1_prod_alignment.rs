mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use common::{TempDir, request, router, send};
use sunrise_panel::config::{Config, parse_loopback_api_url, validate_token_file};
use sunrise_panel::server_api::{LoopbackClient, read_api_token, redact_token};
use sunrise_panel::state::AppState;
use sunrise_panel::store::Store;
use sunrise_panel::supervisor::ProcessSupervisor;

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
fn write_secret(path: &Path, token: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(
        path,
        format!("{{\"address\":\"127.0.0.1:8131\",\"token\":\"{token}\"}}"),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn l1_non_fixture_servers_load_and_relative_paths_resolve_against_config_dir() {
    let dir = TempDir::new("l1-config");
    let cfg_dir = dir.0.join("panel-config");
    let srv = cfg_dir.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let bin = srv.join("sunrise-server");
    #[cfg(unix)]
    write_executable(&bin, "#!/bin/sh\nexit 0\n");
    #[cfg(not(unix))]
    std::fs::write(&bin, b"bin").unwrap();
    let cfg_path = cfg_dir.join("panel.toml");
    let cfg_text = "bind = \"127.0.0.1:8787\"\ndata_dir = \"data\"\ndev_mode = false\nfixtures = false\n\
         server_data_root = \".\"\nconfig_root = \".\"\nserver_binary_allowlist = [\".\"]\n\
         stop_timeout_secs = 120\n\
         [[servers]]\nid = \"smp-main\"\nname = \"SMP Main\"\ndir = \"srv\"\nbinary = \"srv/sunrise-server\"\nport = 25565\n";
    std::fs::write(&cfg_path, cfg_text).unwrap();
    let cfg = Config::load(cfg_path.to_str().unwrap()).unwrap();
    assert_eq!(cfg.servers.len(), 1);
    assert_eq!(
        PathBuf::from(&cfg.servers[0].dir),
        std::fs::canonicalize(&srv).unwrap()
    );
    assert_eq!(
        PathBuf::from(&cfg.servers[0].binary.clone().unwrap()),
        std::fs::canonicalize(&bin).unwrap()
    );
    assert_eq!(
        PathBuf::from(&cfg.data_dir),
        std::fs::canonicalize(cfg_dir.join("data"))
            .unwrap_or(cfg_dir.canonicalize().unwrap().join("data"))
    );

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let state = AppState::new(cfg, "test-build").unwrap();
        assert!(!state.cfg.fixtures);
        let srv_info = state.server("smp-main").expect("configured server loaded");
        assert_eq!(srv_info.label, "SMP Main");
        let (token, _) = state
            .store
            .issue_scoped_token("l1", "owner", "network", "", 3600)
            .unwrap();
        let app = router(state.clone());
        let mut req = request("GET", "/servers");
        req.headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        let (status, _, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("SMP Main"), "{body}");
        let mut req = request("GET", "/servers/smp-main");
        req.headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        let (status, _, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("SMP Main"), "{body}");
    });
}

#[test]
fn l1_invalid_server_config_fails_closed() {
    let dir = TempDir::new("l1-invalid");
    let cfg_dir = dir.0.join("cfg");
    let inside = cfg_dir.join("srv");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let cfg_path = cfg_dir.join("panel.toml");
    let base = "data_dir = \"data\"\nserver_data_root = \".\"\nconfig_root = \".\"\n";

    let cases = [
        (
            "duplicate",
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"srv\"\n[[servers]]\nid=\"a\"\nname=\"B\"\ndir=\"srv\"\n"
            ),
        ),
        (
            "bad-id",
            format!("{base}[[servers]]\nid=\"bad/id\"\nname=\"A\"\ndir=\"srv\"\n"),
        ),
        (
            "outside-root",
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"{}\"\n",
                outside.display()
            ),
        ),
        (
            "bad-api-localhost",
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"srv\"\napi_url=\"http://localhost:8131\"\n"
            ),
        ),
        (
            "bad-api-https",
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"srv\"\napi_url=\"https://127.0.0.1:8131\"\n"
            ),
        ),
        (
            "bad-api-path",
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"srv\"\napi_url=\"http://127.0.0.1:8131/api\"\n"
            ),
        ),
    ];
    for (label, text) in cases {
        std::fs::write(&cfg_path, text).unwrap();
        assert!(
            Config::load(cfg_path.to_str().unwrap()).is_err(),
            "case {label} should fail"
        );
    }

    #[cfg(unix)]
    {
        let token = cfg_dir.join("token.json");
        write_secret(&token, "secret-token-123456");
        let link = cfg_dir.join("token-link.json");
        std::os::unix::fs::symlink(&token, &link).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "{base}[[servers]]\nid=\"a\"\nname=\"A\"\ndir=\"srv\"\napi_token_file=\"{}\"\n",
                link.display()
            ),
        )
        .unwrap();
        assert!(Config::load(cfg_path.to_str().unwrap()).is_err());
        // Wrong mode is rejected too.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_token_file(token.to_str().unwrap()).is_err());
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_token_file(token.to_str().unwrap()).is_ok());
    }

    assert_eq!(
        parse_loopback_api_url("http://127.0.0.1:8131")
            .unwrap()
            .to_string(),
        "127.0.0.1:8131"
    );
    assert!(parse_loopback_api_url("http://127.0.0.1:0").is_err());
    assert!(parse_loopback_api_url("http://127.0.0.2:8131").is_err());
    assert!(parse_loopback_api_url("http://[::1]:8131").is_err());
}

#[cfg(unix)]
#[test]
fn l1_server_add_cli_and_doctor() {
    let dir = TempDir::new("l1-cli");
    let cfg_dir = dir.0.join("cfg");
    let srv_dir = cfg_dir.join("srv");
    std::fs::create_dir_all(&srv_dir).unwrap();
    let bin = srv_dir.join("sunrise-server");
    write_executable(&bin, "#!/bin/sh\nexit 0\n");
    let cfg_path = cfg_dir.join("panel.toml");
    std::fs::write(
        &cfg_path,
        "bind = \"127.0.0.1:8787\"\ndata_dir = \"data\"\nserver_data_root = \".\"\nconfig_root = \".\"\n",
    )
    .unwrap();
    let exe = env!("CARGO_BIN_EXE_sunrise-panel");
    let out = std::process::Command::new(exe)
        .args([
            "server",
            "add",
            "--config",
            cfg_path.to_str().unwrap(),
            "--id",
            "smp-main",
            "--name",
            "SMP Main",
            "--dir",
            srv_dir.to_str().unwrap(),
            "--binary",
            bin.to_str().unwrap(),
            "--port",
            "25565",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let loaded = Config::load(cfg_path.to_str().unwrap()).unwrap();
    assert_eq!(loaded.servers.len(), 1);
    assert_eq!(loaded.servers[0].id, "smp-main");
    assert_eq!(loaded.servers[0].port, Some(25565));

    // Duplicate id fails closed.
    let dup = std::process::Command::new(exe)
        .args([
            "server",
            "add",
            "--config",
            cfg_path.to_str().unwrap(),
            "--id",
            "smp-main",
            "--name",
            "Dup",
            "--dir",
            srv_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!dup.status.success());

    let doctor = std::process::Command::new(exe)
        .args(["doctor", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(stdout.contains("server smp-main: ok"), "{stdout}");
    assert!(!stdout.contains("read-only"), "{stdout}");
    assert!(!stdout.contains("E1a"), "{stdout}");
}

#[test]
fn l1_start_scripts_and_supervisor_alignment() {
    let dir = TempDir::new("l1-scripts");
    let target = dir.0.join("my server");
    let (sh, bat) =
        sunrise_panel::setup_wizard::render_start_scripts_with_port(&target, "Safe", "world", 8443)
            .unwrap();
    assert!(sh.contains("--dir \"$DIR\" run"), "{sh}");
    assert!(sh.contains("127.0.0.1:8443"), "{sh}");
    assert!(sh.contains("127.0.0.1:8443"), "{sh}");
    assert!(!sh.contains("--config \"sunrise"), "{sh}");
    assert!(!sh.contains("--data-dir \"data\""), "{sh}");
    assert!(bat.contains("--dir \"%DIR%\" run"), "{bat}");
    assert!(bat.contains("127.0.0.1:8443"), "{bat}");
    assert!(
        sunrise_panel::setup_wizard::render_start_scripts_with_port(
            Path::new("/srv/bad\npath"),
            "Safe",
            "world",
            8443
        )
        .is_err()
    );
    assert!(
        sunrise_panel::setup_wizard::render_start_scripts_with_port(
            Path::new("/srv/bad\0path"),
            "Safe",
            "world",
            8443
        )
        .is_err()
    );
    assert!(
        sunrise_panel::setup_wizard::render_start_scripts_with_port(
            Path::new("/srv/ok"),
            "Safe",
            "world",
            0
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn l1_supervisor_uses_fixed_dir_run_argv_and_120s_default_timeout() {
    let dir = TempDir::new("l1-sup");
    let cfg_dir = dir.0.join("cfg");
    let srv = cfg_dir.join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    let script = srv.join("sunrise-server");
    write_executable(
        &script,
        "#!/bin/sh\nprintf 'args:%s\\n' \"$*\"\nprintf 'cwd:%s\\n' \"$(pwd)\"\nwhile IFS= read -r line; do [ \"$line\" = stop ] && exit 0; done\n",
    );
    let cfg_path = cfg_dir.join("panel.toml");
    std::fs::write(
        &cfg_path,
        "data_dir = \"data\"\nserver_data_root = \".\"\nconfig_root = \".\"\n[[servers]]\nid=\"smp-main\"\nname=\"SMP Main\"\ndir=\"srv\"\n",
    )
    .unwrap();
    let cfg = Config::load(cfg_path.to_str().unwrap()).unwrap();
    let store = Arc::new(Store::open(&dir.0.join("panel.sqlite")).unwrap());
    let sup = ProcessSupervisor::new(&cfg, dir.0.join("server"), store);
    assert_eq!(sup.stop_timeout(), Duration::from_secs(120));
    sup.start("smp-main").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let lines = sup.console_line_texts("smp-main");
        if lines.iter().any(|l| l.starts_with("cwd:")) {
            let canon = std::fs::canonicalize(&srv).unwrap();
            assert!(
                lines
                    .iter()
                    .any(|l| l == &format!("args:--dir {} run", canon.display())),
                "{lines:?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l == &format!("cwd:{}", canon.display())),
                "{lines:?}"
            );
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{lines:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
    sup.kill("smp-main").unwrap();
}

#[cfg(unix)]
#[test]
fn l1_loopback_proxy_rejects_non_loopback_redirects_caps_and_redacts_token() {
    let dir = TempDir::new("l1-proxy");
    let srv = dir.0.join("srv");
    let token_path = srv.join(".sunrise").join("api.json");
    let secret = "super-secret-token-123456";
    write_secret(&token_path, secret);
    let token_canon = read_api_token(&srv, None).unwrap();
    assert_eq!(token_canon, secret);

    // Symlink token path rejected.
    let link = dir.0.join("api-link.json");
    std::os::unix::fs::symlink(&token_path, &link).unwrap();
    let err = read_api_token(&srv, Some(&link)).unwrap_err();
    assert!(err.contains("symlink") || err.contains("refusing"), "{err}");
    assert!(!err.contains(secret));
    // Wrong mode rejected.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_api_token(&srv, None).is_err());
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Symlinked .sunrise directory rejected.
    let real_dir = dir.0.join("real-sunrise");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::rename(srv.join(".sunrise"), real_dir.join(".sunrise")).unwrap();
    std::os::unix::fs::symlink(real_dir.join(".sunrise"), srv.join(".sunrise")).unwrap();
    assert!(read_api_token(&srv, None).is_err());
    std::fs::remove_file(srv.join(".sunrise")).unwrap();
    std::fs::rename(real_dir.join(".sunrise"), srv.join(".sunrise")).unwrap();

    // Only exact 127.0.0.1 origin accepted.
    assert!(
        LoopbackClient::from_loopback_token("127.0.0.2:8131".parse().unwrap(), secret.into())
            .is_err()
    );
    assert!(
        LoopbackClient::from_loopback_token("192.168.1.5:8131".parse().unwrap(), secret.into())
            .is_err()
    );

    // Mock upstream server: status ok, redirect, oversized body.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for stream in listener.incoming().take(3) {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let auth_ok = req.contains(&format!("Authorization: Bearer {secret}"));
            if req.starts_with("GET /api/v1/status ") {
                let body = if auth_ok {
                    "{\"phase\":\"running\"}"
                } else {
                    "{\"error\":\"unauthorized\"}"
                };
                let status = if auth_ok {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if req.starts_with("GET /api/v1/logs ") {
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else if req.starts_with("GET /api/v1/backups ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&vec![b'a'; 100000]);
            } else {
                let resp =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    let client = LoopbackClient::from_loopback_token(addr, secret.into()).unwrap();
    let status = client.status().unwrap();
    assert_eq!(status["phase"], "running");
    let err = client
        .request_json("GET", "/api/v1/logs", None)
        .unwrap_err();
    assert!(err.contains("redirect"), "{err}");
    assert!(!err.contains(secret));
    let small = LoopbackClient::from_loopback_token(addr, secret.into())
        .unwrap()
        .with_limits(Duration::from_secs(2), 1024);
    let err = small
        .request_json("GET", "/api/v1/backups", None)
        .unwrap_err();
    assert!(err.contains("cap"), "{err}");
    let _ = handle.join();

    // Malformed path and non-/api/v1 paths are rejected without contacting upstream.
    assert!(
        client
            .request_json("GET", "http://127.0.0.1:1/api/v1/status", None)
            .is_err()
    );
    assert!(
        client
            .request_json("GET", "/api/v1/../secret", None)
            .is_err()
    );
    assert!(
        client
            .request_json("DELETE", "/api/v1/status", None)
            .is_err()
    );

    // Redaction of Debug output and helper.
    let debug = format!("{client:?}");
    assert!(!debug.contains(secret), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
    assert_eq!(
        redact_token(&format!("x {secret} y"), secret),
        "x [redacted] y"
    );
}
