mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Request, StatusCode};
use common::{TempDir, fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::config::Config;
use sunrise_panel::mods::{self, PinnedCatalog};
use sunrise_panel::rbac::{self, Permission, Role, Scope, TargetScope};
use sunrise_panel::setup_wizard::{SetupOptions, SetupWizard};
use sunrise_panel::state::AppState;
use sunrise_panel::store::{Store, sha256_hex};
use tower::ServiceExt;

const PORT: u16 = 8137;

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

fn origin() -> String {
    format!("http://127.0.0.1:{PORT}")
}

async fn send_wiz(app: &axum::Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 32 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

fn bootstrap_req(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/setup/bootstrap")
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/json")
        .body(Body::from(json!({"token": token}).to_string()))
        .unwrap()
}

async fn bootstrap(app: &axum::Router, token: &str) -> (String, String) {
    let (status, headers, body) = send_wiz(app, bootstrap_req(token)).await;
    assert_eq!(status, StatusCode::OK, "bootstrap failed: {body}");
    let set = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie = set.split(';').next().unwrap().to_string();
    let v: Value = serde_json::from_str(&body).unwrap();
    (cookie, v["csrf_token"].as_str().unwrap().to_string())
}

fn wiz_post(path: &str, cookie: &str, csrf: &str, body: Value) -> Request<Body> {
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

async fn post_json(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
    path: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, text) = send_wiz(app, wiz_post(path, cookie, csrf, body)).await;
    let v = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, headers, v)
}

fn wiz_get(path: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host())
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap()
}

fn custom_catalog(artifact: &[u8]) -> PinnedCatalog {
    let sha = sha256_hex(artifact);
    let raw = json!({
        "schema_version": 1,
        "plugins": [
            {"id": "ready-mod", "name": "Ready Mod", "version": "0.1.0", "sha256": sha, "api": "0.2"},
            {"id": "source-mod", "name": "Source Mod", "version": "0.1.0", "kind": "native-mod", "sha256": sha, "api": "0.2"}
        ]
    });
    PinnedCatalog::load_from_str(&raw.to_string()).unwrap()
}

async fn run_to_step5(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
    plugins: Value,
    target: &str,
) -> (StatusCode, HeaderMap, Value) {
    let (s, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "step1: {v}");
    let (s, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/2",
        json!({"plugins": plugins, "enable_datapacks": false, "enable_resource_packs": false}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "step2: {v}");
    let (s, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world", "seed": "42", "gamemode": "survival", "difficulty": "normal"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "step3: {v}");
    let (s, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/4",
        json!({"server_name": "J1 Server", "port": 25565, "max_players": 20, "online_mode": false, "panel_enabled": true, "panel_port": 8130, "panel_auth_mode": "token"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "step4: {v}");
    post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/5",
        json!({"target_dir": target}),
    )
    .await
}

#[tokio::test]
async fn j1_setup_owner_token_no_store_perms_badges_and_no_overwrite() {
    let artifact = b"j1-verified-smod-bytes";
    let dir = TempDir::new("j1-owner");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("ready-mod.smod"), artifact).unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = custom_catalog(artifact);
    opts.offline_catalog_dir = Some(offline);
    let wizard = Arc::new(SetupWizard::with_options(opts));
    let app = wizard.clone().router();
    let token = wizard.issue_bootstrap_token().unwrap();
    assert_eq!(
        token.len(),
        64,
        "bootstrap token must be >=256-bit CSPRNG hex"
    );

    let (cookie, csrf) = bootstrap(&app, &token).await;
    let (s, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, headers, page) = send_wiz(&app, wiz_get("/wizard", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(
        page.contains("1-Click Ready"),
        "step2 page missing ready badge"
    );
    assert!(
        page.contains("Native Build Required"),
        "step2 page missing native badge"
    );

    // Step2 already completed above; continue from step3 with only ready-mod selected.
    let (s, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": ["ready-mod"], "enable_datapacks": false, "enable_resource_packs": false}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world", "seed": "42", "gamemode": "survival", "difficulty": "normal"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({"server_name": "J1 Server", "port": 25565, "max_players": 20, "online_mode": false, "panel_enabled": true, "panel_port": 8130, "panel_auth_mode": "token"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let target = dir.0.join("out");
    let (s, headers, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/5",
        json!({"target_dir": target.display().to_string()}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let owner_token = v["admin_token"].as_str().unwrap().to_string();
    assert!(owner_token.starts_with("sr_live_"));
    assert_eq!(v["panel_url"], "http://127.0.0.1:8130/login");

    // Owner + network scope, 24h expiry, hashed at rest, revocable, lifecycle allowed.
    let db_path = target.join("data/panel.sqlite");
    let store = Store::open(&db_path).unwrap();
    let info = store
        .verify_scoped_token(&owner_token)
        .expect("token verifies");
    assert_eq!(info.role, Role::Owner.as_str());
    assert_eq!(info.scope_kind, "network");
    assert_eq!(info.scope_id, "");
    assert_eq!(info.expires_at_ms - info.created_at_ms, 24 * 60 * 60 * 1000);
    let mut auth_headers = HeaderMap::new();
    auth_headers.insert(
        AUTHORIZATION,
        format!("Bearer {owner_token}").parse().unwrap(),
    );
    let (_, principal) = sunrise_panel::auth::resolve_principal(
        &store,
        &Config::default(),
        "127.0.0.1".parse().unwrap(),
        &auth_headers,
    )
    .await
    .expect("owner principal");
    assert!(
        principal
            .grants
            .iter()
            .any(|g| g.role == Role::Owner && g.scope == Scope::Network)
    );
    assert!(
        rbac::authorize(
            &principal.grants,
            Permission::PanelLifecycleExecute,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: None
            },
        )
        .is_ok()
    );
    assert!(store.revoke_scoped_token(&info.prefix));
    assert!(store.verify_scoped_token(&owner_token).is_none());
    drop(store);

    // Permissions on Unix.
    use std::os::unix::fs::PermissionsExt;
    let data_mode = std::fs::metadata(target.join("data"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(data_mode, 0o700);
    let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600);

    // Token never stored in plaintext anywhere under target.
    fn scan(dir: &Path, needle: &str) -> bool {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                if scan(&p, needle) {
                    return true;
                }
            } else if String::from_utf8_lossy(&std::fs::read(&p).unwrap()).contains(needle) {
                return true;
            }
        }
        false
    }
    assert!(!scan(&target, &owner_token));

    // Atomic no-overwrite on rerun keeps existing database bytes intact.
    let before = std::fs::read(&db_path).unwrap();
    let wizard2 = Arc::new(SetupWizard::with_options({
        let mut o = SetupOptions::new(PORT, dir.0.join("work2"));
        o.catalog = custom_catalog(artifact);
        let offline2 = dir.0.join("offline2");
        std::fs::create_dir_all(&offline2).unwrap();
        std::fs::write(offline2.join("ready-mod.smod"), artifact).unwrap();
        o.offline_catalog_dir = Some(offline2);
        o
    }));
    let app2 = wizard2.clone().router();
    let token2 = wizard2.issue_bootstrap_token().unwrap();
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    let (s, _, _) = run_to_step5(
        &app2,
        &cookie2,
        &csrf2,
        json!(["ready-mod"]),
        &target.display().to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
}

fn bearer(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("j1", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn get_req(uri: &str, bearer: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

#[tokio::test]
async fn j1_invite_friends_card_admin_owner_only_and_dom_safe() {
    let (_dir, state) = fixture_state("j1-friends");
    let server_dir = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(&server_dir).unwrap();
    std::fs::write(server_dir.join("server.properties"), "server-port=25570\n").unwrap();
    let app = router(state.clone());
    let admin = bearer(&state, "admin", "server", "smp-main");
    let owner = bearer(&state, "owner", "network", "");
    let viewer = bearer(&state, "viewer", "server", "smp-main");

    let (s, headers, page) = send(&app, get_req("/servers/smp-main", &admin)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(page.contains("Invite Friends"));
    assert!(page.contains("25570"));
    assert!(page.contains("data-copy="));
    assert!(page.contains("Copy LAN address") || page.contains("no active LAN IPv4"));
    assert!(page.contains("Tailscale"));
    assert!(page.contains("online"));
    assert!(!page.contains("onclick="));

    let (s, _, page) = send(&app, get_req("/servers/smp-main", &owner)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Invite Friends"));
    assert!(!page.contains("onclick="));

    let (s, headers, page) = send(&app, get_req("/servers/smp-main", &viewer)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(!page.contains("Invite Friends"));
    assert!(!page.contains("data-copy="));

    let viewer_net = bearer(&state, "viewer", "network", "");
    let (s, _, page) = send(&app, get_req("/servers/smp-main", &viewer_net)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!page.contains("Invite Friends"));
}

#[test]
fn j1_cli_defaults_online_and_accepts_offline_catalog_override() {
    let dir = TempDir::new("j1-cli");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sunrise-setup"))
        .args(["--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--offline-catalog"));
    assert!(help.contains("enabled by default"));

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sunrise-setup"))
        .args([
            "--bind",
            "127.0.0.1:0",
            "--work-dir",
            dir.0.join("work").to_str().unwrap(),
            "--offline-catalog",
            offline.to_str().unwrap(),
            "--no-browser",
        ])
        .env("CI", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("http://127.0.0.1:") && line.contains("?bootstrap=") {
                let _ = tx.send(line.trim().to_string());
                break;
            }
        }
    });
    let line = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("wizard prints loopback bootstrap URL without --online");
    assert!(line.starts_with("http://127.0.0.1:"));
    assert!(sunrise_panel::opener::is_loopback_wizard_url(&line));
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn j1_mod_badges_from_catalog_kind_and_archive_metadata() {
    assert_eq!(mods::install_badge("libdemo.so"), ("ok", "1-Click Ready"));
    assert_eq!(
        mods::install_badge("Cargo.toml"),
        ("warn", "Native Build Required")
    );
    assert_eq!(mods::catalog_badge("mod"), ("ok", "1-Click Ready"));
    assert_eq!(
        mods::catalog_badge("native-mod"),
        ("warn", "Native Build Required")
    );

    let (_dir, state) = fixture_state("j1-mod-badges");
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let fixture = json!({
        "schema": 2,
        "serial": 1,
        "generated": "2026-12-28T00:00:00Z",
        "builds": [{"id": "nightly-2026-11-20-9425651", "commit": "9425651"}],
        "categories": [{"id": "utility", "icon": "wrench", "kinds": ["mod", "native-mod"]}],
        "projects": [
            {
                "id": "READY001", "slug": "ready", "mod": "ready", "kind": "mod",
                "name": "Ready Mod", "summary": "precompiled", "icon": "pages/READY001/icon.png",
                "categories": ["utility"], "downloads": 1,
                "releases": [{"version": "1.0.0", "published": "2026-12-01", "sunrise": "nightly-2026-11-20-9425651",
                    "fits": ["nightly-2026-11-20-9425651"], "does_not_fit": [], "file": {
                        "url": "https://github.com/example/ready/releases/download/v1.0.0/ready.smod",
                        "size": 100, "sha256": sha_a }}]
            },
            {
                "id": "SOURCE01", "slug": "source", "mod": "source", "kind": "native-mod",
                "name": "Source Mod", "summary": "needs build", "icon": "pages/SOURCE01/icon.png",
                "categories": ["utility"], "downloads": 2,
                "releases": [{"version": "0.1.0", "published": "2026-12-01", "sunrise": "nightly-2026-11-20-9425651",
                    "fits": ["nightly-2026-11-20-9425651"], "does_not_fit": [], "file": {
                        "url": "https://github.com/example/source/releases/download/v0.1.0/source.smod",
                        "size": 100, "sha256": sha_b }}]
            }
        ]
    });
    state.catalog.seed_fixture(&fixture.to_string()).unwrap();
    let app = router(state.clone());
    let admin = bearer(&state, "admin", "server", "smp-main");
    let (s, headers, page) = send(&app, get_req("/servers/smp-main/mods", &admin)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(page.contains("1-Click Ready"));
    assert!(page.contains("Native Build Required"));
    assert!(!page.contains("onclick="));
}
