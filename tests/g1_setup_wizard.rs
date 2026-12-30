mod common;

use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Request, StatusCode};
use common::TempDir;
use serde_json::{Value, json};
use sunrise_panel::auth::resolve_principal;
use sunrise_panel::config::Config;
use sunrise_panel::identity::IdentitySource;
use sunrise_panel::mods::PinnedCatalog;
use sunrise_panel::rbac::{Role, Scope};
use sunrise_panel::setup_wizard::{
    ProvisionFile, SetupMode, SetupOptions, SetupProfile, SetupWizard, atomic_provision_dir,
    recommended_plugins, render_start_scripts, scan_paper_server, validate_script_safe,
    validate_setup_bind,
};
use sunrise_panel::store::{Store, sha256_hex};
use tower::ServiceExt;

const PORT: u16 = 8137;

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

fn origin() -> String {
    format!("http://127.0.0.1:{PORT}")
}

fn new_wizard(_dir: &TempDir, options: SetupOptions) -> (Arc<SetupWizard>, Router, String) {
    let wizard = Arc::new(SetupWizard::with_options(options));
    let router = wizard.clone().router();
    let token = wizard.issue_bootstrap_token().unwrap();
    (wizard, router, token)
}

fn default_wizard(dir: &TempDir) -> (Arc<SetupWizard>, Router, String) {
    new_wizard(dir, SetupOptions::new(PORT, dir.0.join("work")))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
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

async fn bootstrap(app: &Router, token: &str) -> (String, String) {
    let (status, headers, body) = send(app, bootstrap_req(token)).await;
    assert_eq!(status, StatusCode::OK, "bootstrap failed: {body}");
    let set = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set.contains("HttpOnly"), "cookie must be HttpOnly: {set}");
    assert!(
        set.contains("SameSite=Strict"),
        "cookie must be SameSite=Strict: {set}"
    );
    let cookie = set.split(';').next().unwrap().to_string();
    let v: Value = serde_json::from_str(&body).unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf)
}

fn post_req(path: &str, cookie: &str, csrf: &str, body: Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/json")
        .header("cookie", cookie);
    if !csrf.is_empty() {
        builder = builder.header("x-sunrise-csrf", csrf);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

async fn post_json(
    app: &Router,
    cookie: &str,
    csrf: &str,
    path: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, text) = send(app, post_req(path, cookie, csrf, body)).await;
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, headers, value)
}

async fn get_req(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host());
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    send(app, builder.body(Body::empty()).unwrap()).await
}

async fn advance_to_step3(app: &Router, cookie: &str, csrf: &str) {
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step1: {v}");
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/2",
        json!({"plugins": [], "enable_datapacks": false, "enable_resource_packs": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step2: {v}");
}

struct ZipEntrySpec<'a> {
    name: &'a str,
    data: &'a [u8],
    method: u16,
    external_attrs: u32,
    flags: u16,
}

fn file_entry<'a>(name: &'a str, data: &'a [u8]) -> ZipEntrySpec<'a> {
    ZipEntrySpec {
        name,
        data,
        method: 0,
        external_attrs: 0o100644 << 16,
        flags: 0,
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn build_zip(entries: &[ZipEntrySpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let compressed = if entry.method == 8 {
            deflate(entry.data)
        } else {
            entry.data.to_vec()
        };
        let crc = crc32(entry.data);
        let offset = out.len() as u32;
        let name = entry.name.as_bytes();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&compressed);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&entry.flags.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.external_attrs.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

async fn upload_zip(
    app: &Router,
    cookie: &str,
    csrf: &str,
    filename: &str,
    bytes: &[u8],
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/step/3/map-zip")
        .header("host", host())
        .header("origin", origin())
        .header("cookie", cookie)
        .header("x-sunrise-csrf", csrf)
        .header("content-type", "application/zip")
        .header("x-map-filename", filename)
        .body(Body::from(bytes.to_vec()))
        .unwrap();
    let (status, _, text) = send(app, req).await;
    (
        status,
        serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text})),
    )
}

#[test]
fn g1_refuses_non_loopback_bind() {
    assert!(validate_setup_bind("127.0.0.1:8137").is_ok());
    assert!(validate_setup_bind("[::1]:8137").is_ok());
    assert!(validate_setup_bind("127.0.0.1:0").is_ok());
    let err = validate_setup_bind("0.0.0.0:8137").unwrap_err();
    assert!(err.contains("non-loopback"), "{err}");
    assert!(validate_setup_bind("192.168.1.20:8137").is_err());
    assert!(validate_setup_bind("[::]:8137").is_err());
    assert!(validate_setup_bind("panel.example.ts.net:8137").is_err());
}

#[tokio::test]
async fn g1_host_dns_rebinding_and_origin_cross_origin_rejected() {
    let dir = TempDir::new("g1-host");
    let (wizard, app, token) = default_wizard(&dir);
    assert_eq!(wizard.port(), PORT);

    for bad_host in [
        "evil.example:8137",
        "127.0.0.1:9999",
        "127.0.0.1",
        "localhost",
    ] {
        let req = Request::builder()
            .method("GET")
            .uri("/")
            .header("host", bad_host)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "host {bad_host}: {body}");
        assert_eq!(
            headers.get("content-security-policy").unwrap(),
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        );
    }

    for good_host in ["127.0.0.1:8137", "localhost:8137", "[::1]:8137"] {
        let req = Request::builder()
            .method("GET")
            .uri("/")
            .header("host", good_host)
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "host {good_host}");
    }

    // Cross-origin POST rejected.
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/bootstrap")
        .header("host", host())
        .header("origin", "http://evil.example")
        .header("content-type", "application/json")
        .body(Body::from(json!({"token": token}).to_string()))
        .unwrap();
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Missing Origin and Referer rejected.
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/bootstrap")
        .header("host", host())
        .header("content-type", "application/json")
        .body(Body::from(json!({"token": token}).to_string()))
        .unwrap();
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid same-origin bootstrap works and token is single-use.
    let (cookie, csrf) = bootstrap(&app, &token).await;
    let (status, _, _) = send(&app, bootstrap_req(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Cross-origin state mutation rejected even with valid cookie+csrf.
    let mut req = post_req(
        "/api/setup/step/1",
        &cookie,
        &csrf,
        json!({"profile": "small", "mode": "vanilla"}),
    );
    req.headers_mut().insert(
        "origin",
        axum::http::HeaderValue::from_static("http://evil.example"),
    );
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Same-origin Referer (without Origin) is accepted.
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/step/1")
        .header("host", host())
        .header("referer", format!("http://127.0.0.1:{PORT}/wizard"))
        .header("cookie", &cookie)
        .header("x-sunrise-csrf", &csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"profile": "small", "mode": "vanilla"}).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn g1_security_headers_and_get_mutations_rejected() {
    let dir = TempDir::new("g1-headers");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, _csrf) = bootstrap(&app, &token).await;
    for path in ["/", "/wizard", "/api/setup/state"] {
        let (status, headers, _) = get_req(&app, path, Some(&cookie)).await;
        assert!(matches!(status, StatusCode::OK), "{path} status {status}");
        let csp = headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'self'"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    }
    for path in [
        "/api/setup/bootstrap",
        "/api/setup/step/1",
        "/api/setup/step/2",
        "/api/setup/step/3",
        "/api/setup/step/4",
        "/api/setup/step/5",
        "/api/setup/provision",
        "/api/setup/cancel",
    ] {
        let (status, headers, _) = get_req(&app, path, Some(&cookie)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "GET {path}");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    }
}

#[tokio::test]
async fn g1_session_csrf_expiry_and_invalidation() {
    let dir = TempDir::new("g1-session");
    let opts = SetupOptions::new(PORT, dir.0.join("work"));
    let (_wizard, app, token) = new_wizard(&dir, opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;

    // Missing/invalid cookie rejected.
    let (status, _, _) = get_req(&app, "/api/setup/state", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = get_req(&app, "/api/setup/state", Some("sunrise_setup=deadbeef")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // State works with cookie and exposes CSRF.
    let (status, _, body) = get_req(&app, "/api/setup/state", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["csrf_token"].as_str().unwrap(), csrf);

    // Missing and wrong CSRF rejected.
    let (status, _, _) = post_json(
        &app,
        &cookie,
        "",
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_json(
        &app,
        &cookie,
        "wrong-csrf",
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid CSRF succeeds.
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Cancel invalidates session immediately.
    let (status, headers, _) =
        post_json(&app, &cookie, &csrf, "/api/setup/cancel", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let cleared = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"));
    let (status, _, _) = get_req(&app, "/api/setup/state", Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": []}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Expiry.
    let dir2 = TempDir::new("g1-expiry");
    let mut opts2 = SetupOptions::new(PORT, dir2.0.join("work2"));
    opts2.session_ttl_ms = 1_000;
    let (wizard2, app2, token2) = new_wizard(&dir2, opts2);
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    wizard2.advance_clock_ms(5_000);
    let (status, _, _) = post_json(
        &app2,
        &cookie2,
        &csrf2,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = get_req(&app2, "/api/setup/state", Some(&cookie2)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn g1_profile_modded_auto_plugins_and_catalog() {
    let dir = TempDir::new("g1-profile");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;

    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/1",
        json!({"profile": "expert", "mode": "modded"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let plugins: Vec<&str> = v["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for required in [
        "sunrise-banitem",
        "sunrise-clearlag",
        "sunrise-coreprotect",
        "sunrise-miningworlds",
    ] {
        assert!(
            plugins.contains(&required),
            "missing {required}: {plugins:?}"
        );
    }

    let (status, _, body) = get_req(&app, "/api/setup/catalog", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let catalog: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(catalog["plugin_count"], 43);
    assert_eq!(catalog["plugins"].as_array().unwrap().len(), 43);
    assert!(
        catalog["certified_importers"]
            .as_array()
            .unwrap()
            .contains(&json!("LuckPerms"))
    );

    // Unknown plugin rejected.
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": ["sunrise-vault", "not-a-plugin"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Modded mode auto-enables the four required plugins even if omitted.
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": ["sunrise-vault"], "enable_datapacks": true, "enable_resource_packs": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let selected: Vec<&str> = v["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(selected.contains(&"sunrise-vault"));
    for required in [
        "sunrise-banitem",
        "sunrise-clearlag",
        "sunrise-coreprotect",
        "sunrise-miningworlds",
    ] {
        assert!(selected.contains(&required), "missing {required}");
    }
    assert_eq!(v["enable_datapacks"], true);
    assert_eq!(v["enable_resource_packs"], true);

    let catalog = (
        SetupProfile::Small,
        SetupMode::Vanilla,
        recommended_plugins(SetupProfile::Small, SetupMode::Vanilla),
    );
    assert!(catalog.2.contains(&"sunrise-vault".to_string()));
}

#[tokio::test]
async fn g1_ssr_bootstrap_form_flow() {
    let dir = TempDir::new("g1-ssr");
    let (_wizard, app, token) = default_wizard(&dir);
    let (status, _, body) = get_req(&app, &format!("/?bootstrap={token}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Sunrise guided setup"));
    assert!(body.contains("name=\"token\""));

    // Bootstrap via form POST sets cookie and redirects.
    let form = format!("token={token}");
    let req = Request::builder()
        .method("POST")
        .uri("/bootstrap")
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, headers, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get("location").unwrap(), "/wizard");
    let cookie = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (status, _, body) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Step 1"));
    assert!(body.contains("small"));
    assert!(body.contains("medium"));
    assert!(body.contains("expert"));
    assert!(body.contains("vanilla"));
    assert!(body.contains("modded"));
    let csrf = {
        let marker = "name=\"_csrf\" value=\"";
        let start = body.find(marker).unwrap() + marker.len();
        let end = body[start..].find('"').unwrap() + start;
        body[start..end].to_string()
    };
    let form = format!("profile=small&mode=vanilla&_csrf={csrf}");
    let req = Request::builder()
        .method("POST")
        .uri("/wizard/step/1")
        .header("host", host())
        .header("origin", origin())
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", &cookie)
        .body(Body::from(form))
        .unwrap();
    let (status, headers, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get("location").unwrap(), "/wizard");
    let (status, _, body) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Step 2"));
    assert!(body.contains("sunrise-coreprotect"));
}

#[tokio::test]
async fn g1_map_zip_rejects_zip_slip_bomb_zip64_symlink_and_accepts_valid() {
    let dir = TempDir::new("g1-mapzip");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step3(&app, &cookie, &csrf).await;

    // Zip-slip.
    let slip = build_zip(&[file_entry("../evil.txt", b"pwn")]);
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &slip).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "unsafe_archive_path");
    assert!(!dir.0.join("evil.txt").exists());
    assert!(!dir.0.join("work").join("evil.txt").exists());

    // Symlink entry.
    let symlink_zip = build_zip(&[ZipEntrySpec {
        name: "world/link",
        data: b"/etc/passwd",
        method: 0,
        external_attrs: 0o120777 << 16,
        flags: 0,
    }]);
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &symlink_zip).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "unsafe_archive_entry");

    // Nested archive.
    let nested = build_zip(&[file_entry("world/inner.zip", b"PK")]);
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &nested).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    // Encrypted entry.
    let encrypted = build_zip(&[ZipEntrySpec {
        name: "world/level.dat",
        data: b"secret",
        method: 0,
        external_attrs: 0o100644 << 16,
        flags: 0x0001,
    }]);
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &encrypted).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    // Zip bomb (very high ratio).
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let bomb = build_zip(&[ZipEntrySpec {
        name: "world/level.dat",
        data: &zeros,
        method: 8,
        external_attrs: 0o100644 << 16,
        flags: 0,
    }]);
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &bomb).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "zip_bomb_rejected");

    // ZIP64 marker in EOCD total entries.
    let mut zip64 = build_zip(&[file_entry("world/level.dat", b"level")]);
    let eocd = zip64.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    zip64[eocd + 8..eocd + 10].copy_from_slice(&0xFFFFu16.to_le_bytes());
    zip64[eocd + 10..eocd + 12].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &zip64).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    // Bad filename rejected.
    let valid = build_zip(&[file_entry("world/level.dat", b"level")]);
    let (status, _) = upload_zip(&app, &cookie, &csrf, "../evil.zip", &valid).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid map accepted and staged in session scratch.
    let (status, v) = upload_zip(&app, &cookie, &csrf, "world.zip", &valid).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["world"]["kind"], "import_map");
    assert_eq!(v["world"]["entries"], 1);
    assert_eq!(v["world"]["filename"], "world.zip");
}

#[tokio::test]
async fn g1_paper_scan_read_only_detects_importers_and_redacts_rcon() {
    let dir = TempDir::new("g1-paper");
    let source = dir.0.join("paper");
    std::fs::create_dir_all(source.join("plugins")).unwrap();
    std::fs::create_dir_all(source.join("world")).unwrap();
    std::fs::create_dir_all(source.join("world_nether")).unwrap();
    std::fs::write(source.join("plugins/LuckPerms-Bukkit-5.4.jar"), b"lp").unwrap();
    std::fs::write(source.join("plugins/EssentialsX-2.20.jar"), b"ess").unwrap();
    std::fs::write(source.join("plugins/CoreProtect-22.jar"), b"cp").unwrap();
    std::fs::write(source.join("plugins/sunrise-vault-0.1.0.jar"), b"sv").unwrap();
    std::fs::write(source.join("plugins/UnknownThing.jar"), b"x").unwrap();
    std::fs::write(source.join("world/level.dat"), b"level").unwrap();
    std::fs::write(source.join("world_nether/level.dat"), b"nether").unwrap();
    let properties = "#Keep this comment\nserver-port=25565\nlevel-name=world\nrcon.password=supersecret\nmotd=Paper Server\n";
    std::fs::write(source.join("server.properties"), properties).unwrap();

    let snapshot = |root: &Path| -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else {
                    let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
                    out.push((rel, std::fs::read(&p).unwrap()));
                }
            }
        }
        walk(root, root, &mut out);
        out.sort();
        out
    };
    let before = snapshot(&source);

    let report = scan_paper_server(&source).unwrap();
    assert!(report.source_unchanged);
    assert!(report.plugins_dir_found);
    for imp in ["LuckPerms", "EssentialsX", "CoreProtect"] {
        assert!(
            report.certified_importers.iter().any(|i| i == imp),
            "missing {imp}: {:?}",
            report.certified_importers
        );
    }
    assert!(
        report
            .catalog_plugins_detected
            .iter()
            .any(|p| p == "sunrise-vault")
    );
    assert_eq!(report.worlds, vec!["world", "world_nether"]);
    assert_eq!(report.level_name.as_deref(), Some("world"));
    let redacted = report.server_properties_redacted.as_deref().unwrap();
    assert!(redacted.contains("rcon.password=[REDACTED]"), "{redacted}");
    assert!(!redacted.contains("supersecret"));
    assert!(redacted.contains("#Keep this comment"));
    assert_eq!(snapshot(&source), before);

    // HTTP scan + step 4 preview never leak the rcon password.
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step3(&app, &cookie, &csrf).await;
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "scan_paper", "path": source.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(!text.contains("supersecret"), "{text}");
    assert!(text.contains("[REDACTED]"));
    assert_eq!(v["world"]["kind"], "scan_paper");

    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({"server_name": "Paper Migrated", "port": 25565, "max_players": 30, "online_mode": true, "panel_enabled": true, "panel_port": 8130, "panel_auth_mode": "tailscale"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let preview = v["preview"]["server_properties_redacted"].as_str().unwrap();
    assert!(preview.contains("rcon.password=[REDACTED]"), "{preview}");
    assert!(!preview.contains("supersecret"));
    assert!(preview.contains("#Keep this comment"));
    assert!(preview.contains("motd=Paper Migrated"));
    assert_eq!(snapshot(&source), before);

    // Symlink source refused.
    let link = dir.0.join("paper-link");
    symlink(&source, &link).unwrap();
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "scan_paper", "path": link.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "symlink_refused");
}

#[tokio::test]
async fn g1_wizard_ssr_escapes_paper_properties_html_injection() {
    let dir = TempDir::new("g1-wizard-xss");
    let source = dir.0.join("paper");
    std::fs::create_dir_all(source.join("world")).unwrap();
    std::fs::write(source.join("world/level.dat"), b"level").unwrap();
    let payload = "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.test\">";
    std::fs::write(
        source.join("server.properties"),
        format!("server-port=25565\nlevel-name=world\nmotd=Paper\nresource-pack={payload}\n"),
    )
    .unwrap();

    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step3(&app, &cookie, &csrf).await;
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "scan_paper", "path": source.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let (status, _, body) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("&lt;meta"),
        "wizard must escape preview: {body}"
    );
    assert!(!body.contains("<meta http-equiv"), "{body}");
    assert!(!body.contains(payload), "{body}");
}

fn custom_catalog(artifact: &[u8]) -> PinnedCatalog {
    let sha = sha256_hex(artifact);
    let raw = json!({
        "schema_version": 1,
        "plugins": [{
            "id": "test-mod",
            "name": "Test Mod",
            "version": "0.1.0",
            "sha256": sha,
            "api": "0.2"
        }]
    });
    sunrise_panel::mods::PinnedCatalog::load_from_str(&raw.to_string()).unwrap()
}

async fn run_flow_to_step5(
    app: &Router,
    cookie: &str,
    csrf: &str,
    profile: &str,
    mode: &str,
    plugins: Value,
    target: &str,
) -> (StatusCode, HeaderMap, Value) {
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/1",
        json!({"profile": profile, "mode": mode}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step1: {v}");
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/2",
        json!({"plugins": plugins, "enable_datapacks": true, "enable_resource_packs": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step2: {v}");
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "seed": "12345", "gamemode": "survival", "difficulty": "normal", "level_name": "overworld"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step3: {v}");
    let (status, _, v) = post_json(
        app,
        cookie,
        csrf,
        "/api/setup/step/4",
        json!({
            "server_name": "My Sunrise Server",
            "port": 25565,
            "max_players": 15,
            "online_mode": false,
            "panel_enabled": true,
            "panel_port": 8130,
            "panel_auth_mode": "token"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "step4: {v}");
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
async fn g1_offline_smod_verified_and_atomic_provision_with_scoped_admin_token() {
    let artifact = b"verified-native-smod-bytes";
    let catalog = custom_catalog(artifact);
    let dir = TempDir::new("g1-provision");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("test-mod.smod"), artifact).unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = catalog;
    opts.offline_catalog_dir = Some(offline);
    let (wizard, app, token) = new_wizard(&dir, opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;

    let target = dir.0.join("out dir with space");
    let (status, headers, v) = run_flow_to_step5(
        &app,
        &cookie,
        &csrf,
        "small",
        "vanilla",
        json!(["test-mod"]),
        target.to_str().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(headers.get("set-cookie").is_some());
    let admin_token = v["admin_token"].as_str().unwrap().to_string();
    assert!(admin_token.starts_with("sr_live_"), "{admin_token}");
    assert_eq!(v["panel_auth_mode"], "token");
    assert_eq!(v["plugins"], json!(["test-mod"]));
    assert!(wizard.finished_snapshot().is_some());

    // Session invalidated on finish.
    let (status, _, _) = get_req(&app, "/api/setup/state", Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/5",
        json!({"target_dir": target.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // All expected files exist with safe modes.
    for rel in [
        "server.toml",
        "server.properties",
        "panel.toml",
        "data/panel.sqlite",
        "sunrise-mods/test-mod.smod",
        "start-sunrise.sh",
        "start-sunrise.bat",
    ] {
        assert!(target.join(rel).is_file(), "missing {rel}");
    }
    assert!(!target.join("panel-admin-token.sha256").exists());
    let sh_mode = std::fs::metadata(target.join("start-sunrise.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sh_mode, 0o755);
    let panel_mode = std::fs::metadata(target.join("panel.toml"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(panel_mode, 0o600);
    let db_path = target.join("data/panel.sqlite");
    let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600);
    let data_dir_mode = std::fs::metadata(target.join("data"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(data_dir_mode, 0o700);

    // Returned admin token authenticates against the provisioned panel store and auth.
    let store = Store::open(&db_path).unwrap();
    let info = store
        .verify_scoped_token(&admin_token)
        .expect("setup token must verify against panel.sqlite");
    assert_eq!(info.role, "owner");
    assert_eq!(info.scope_kind, "network");
    assert_eq!(info.scope_id, "");
    assert_eq!(info.expires_at_ms - info.created_at_ms, 24 * 60 * 60 * 1000);
    let mut auth_headers = HeaderMap::new();
    auth_headers.insert(
        AUTHORIZATION,
        format!("Bearer {admin_token}").parse().unwrap(),
    );
    let (identity, principal) = resolve_principal(
        &store,
        &Config::default(),
        "127.0.0.1".parse().unwrap(),
        &auth_headers,
    )
    .await
    .expect("setup token must resolve to a principal");
    assert_eq!(identity.source, IdentitySource::Token);
    assert!(
        principal
            .grants
            .iter()
            .any(|g| g.role == Role::Owner && g.scope == Scope::Network)
    );

    // Admin token is hashed at rest and never present in plaintext on disk.
    fn scan_plaintext(dir: &Path, needle: &str) -> bool {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                if scan_plaintext(&p, needle) {
                    return true;
                }
            } else {
                let bytes = std::fs::read(&p).unwrap();
                if String::from_utf8_lossy(&bytes).contains(needle) {
                    return true;
                }
            }
        }
        false
    }
    assert!(!scan_plaintext(&target, &admin_token));
    assert_eq!(
        std::fs::read(target.join("sunrise-mods/test-mod.smod")).unwrap(),
        artifact
    );

    let props = std::fs::read_to_string(target.join("server.properties")).unwrap();
    assert!(props.contains("motd=My Sunrise Server"));
    assert!(props.contains("online-mode=false"));
    assert!(props.contains("max-players=15"));
    assert!(props.contains("level-name=overworld"));
    assert!(props.contains("level-seed=12345"));
    let server_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(target.join("server.toml")).unwrap()).unwrap();
    assert_eq!(
        server_toml["server"]["motd"].as_str(),
        Some("My Sunrise Server")
    );
    assert_eq!(server_toml["server"]["port"].as_integer(), Some(25565));
    assert_eq!(server_toml["world"]["name"].as_str(), Some("overworld"));
    assert_eq!(server_toml["world"]["seed"].as_str(), Some("12345"));
    assert!(server_toml["properties"].is_table());
    assert!(server_toml["engine"].is_table());
    let panel_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(target.join("panel.toml")).unwrap()).unwrap();
    assert_eq!(panel_toml["bind"].as_str(), Some("127.0.0.1:8130"));
    assert_eq!(panel_toml["dev_mode"].as_bool(), Some(false));
    let configured_servers = panel_toml["servers"].as_array().unwrap();
    assert_eq!(configured_servers.len(), 1);
    assert_eq!(
        configured_servers[0]["id"].as_str(),
        Some("my-sunrise-server")
    );
    assert_eq!(configured_servers[0]["dir"].as_str(), Some("."));
    assert_eq!(configured_servers[0]["port"].as_integer(), Some(25565));

    let sh = std::fs::read_to_string(target.join("start-sunrise.sh")).unwrap();
    let bat = std::fs::read_to_string(target.join("start-sunrise.bat")).unwrap();
    assert!(sh.contains("cd \""));
    assert!(bat.contains("cd /d \""));
    assert!(sh.contains("out dir with space"));
    assert!(bat.contains("out dir with space"));

    // No-overwrite: provisioning onto existing target fails and preserves it.
    let dir2 = TempDir::new("g1-overwrite");
    let mut opts2 = SetupOptions::new(PORT, dir2.0.join("work"));
    opts2.catalog = custom_catalog(artifact);
    let offline2 = dir2.0.join("offline");
    std::fs::create_dir_all(&offline2).unwrap();
    std::fs::write(offline2.join("test-mod.smod"), artifact).unwrap();
    opts2.offline_catalog_dir = Some(offline2);
    let (_w2, app2, token2) = new_wizard(&dir2, opts2);
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    let existing = dir2.0.join("existing");
    std::fs::create_dir_all(&existing).unwrap();
    std::fs::write(existing.join("sentinel.txt"), b"keep me").unwrap();
    let (status, _, v) = run_flow_to_step5(
        &app2,
        &cookie2,
        &csrf2,
        "small",
        "vanilla",
        json!(["test-mod"]),
        existing.to_str().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(
        std::fs::read(existing.join("sentinel.txt")).unwrap(),
        b"keep me"
    );
    assert!(!existing.join("server.toml").exists());
}

#[tokio::test]
async fn g1_offline_smod_sha_mismatch_symlink_and_traversal_rejected() {
    let artifact = b"expected-bytes";
    let dir = TempDir::new("g1-smod-bad");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("test-mod.smod"), b"tampered-bytes").unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = custom_catalog(artifact);
    opts.offline_catalog_dir = Some(offline);
    let (_wizard, app, token) = new_wizard(&dir, opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    let target = dir.0.join("out-mismatch");
    let (status, _, v) = run_flow_to_step5(
        &app,
        &cookie,
        &csrf,
        "small",
        "vanilla",
        json!(["test-mod"]),
        target.to_str().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "sha256_mismatch");
    assert!(!target.exists());

    // Symlink artifact refused.
    let dir2 = TempDir::new("g1-smod-link");
    let offline2 = dir2.0.join("offline");
    std::fs::create_dir_all(&offline2).unwrap();
    let real = dir2.0.join("real.smod");
    std::fs::write(&real, artifact).unwrap();
    symlink(&real, offline2.join("test-mod.smod")).unwrap();
    let mut opts2 = SetupOptions::new(PORT, dir2.0.join("work"));
    opts2.catalog = custom_catalog(artifact);
    opts2.offline_catalog_dir = Some(offline2);
    let (_w2, app2, token2) = new_wizard(&dir2, opts2);
    let (cookie2, csrf2) = bootstrap(&app2, &token2).await;
    let target2 = dir2.0.join("out-link");
    let (status, _, v) = run_flow_to_step5(
        &app2,
        &cookie2,
        &csrf2,
        "small",
        "vanilla",
        json!(["test-mod"]),
        target2.to_str().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "symlink_refused");
    assert!(!target2.exists());

    // Traversal plugin id in catalog rejected at provisioning.
    let dir3 = TempDir::new("g1-smod-trav");
    let offline3 = dir3.0.join("offline");
    std::fs::create_dir_all(&offline3).unwrap();
    let raw = json!({
        "schema_version": 1,
        "plugins": [{
            "id": "../evil",
            "version": "0.1.0",
            "sha256": sha256_hex(artifact)
        }]
    });
    let bad_catalog = sunrise_panel::mods::PinnedCatalog::load_from_str(&raw.to_string()).unwrap();
    let mut opts3 = SetupOptions::new(PORT, dir3.0.join("work"));
    opts3.catalog = bad_catalog;
    opts3.offline_catalog_dir = Some(offline3);
    let (_w3, app3, token3) = new_wizard(&dir3, opts3);
    let (cookie3, csrf3) = bootstrap(&app3, &token3).await;
    let (status, _, v) = post_json(
        &app3,
        &cookie3,
        &csrf3,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app3,
        &cookie3,
        &csrf3,
        "/api/setup/step/2",
        json!({"plugins": ["../evil"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, _) = post_json(
        &app3,
        &cookie3,
        &csrf3,
        "/api/setup/step/3",
        json!({"kind": "new"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = post_json(
        &app3,
        &cookie3,
        &csrf3,
        "/api/setup/step/4",
        json!({"server_name": "Traversal"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let target3 = dir3.0.join("out-trav");
    let (status, _, v) = post_json(
        &app3,
        &cookie3,
        &csrf3,
        "/api/setup/step/5",
        json!({"target_dir": target3.to_str().unwrap()}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "invalid_catalog_id");
    assert!(!target3.exists());
}

#[tokio::test]
async fn g1_script_injection_rejected_crlf_nul_quotes() {
    for bad in [
        "evil\nname",
        "evil\rname",
        "evil\0name",
        "evil\"name",
        "evil'name",
        "evil;rm -rf /",
        "evil$(id)",
        "evil`id`",
    ] {
        assert!(
            validate_script_safe(bad, "name").is_err(),
            "should reject {bad:?}"
        );
    }
    assert!(validate_script_safe("/srv/my server", "path").is_ok());

    let dir = TempDir::new("g1-inject");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step3(&app, &cookie, &csrf).await;

    for bad_world in [
        "bad\nworld",
        "bad\rworld",
        "bad\0world",
        "bad\"world",
        "bad'world",
    ] {
        let (status, _, v) = post_json(
            &app,
            &cookie,
            &csrf,
            "/api/setup/step/3",
            json!({"kind": "new", "level_name": bad_world}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_world:?}: {v}");
    }
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world", "seed": "x\"; rm -rf /"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for bad_name in [
        "evil\nname",
        "evil\rname",
        "evil\0name",
        "evil\"name",
        "evil'name",
    ] {
        let (status, _, v) = post_json(
            &app,
            &cookie,
            &csrf,
            "/api/setup/step/4",
            json!({"server_name": bad_name}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_name:?}: {v}");
    }
    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({"server_name": "Safe Server"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for bad_target in [
        "/tmp/bad\"dir",
        "/tmp/bad\ndir",
        "/tmp/bad\0dir",
        "/tmp/bad'dir",
    ] {
        let (status, _, v) = post_json(
            &app,
            &cookie,
            &csrf,
            "/api/setup/step/5",
            json!({"target_dir": bad_target}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_target:?}: {v}");
    }

    let (sh, bat) =
        render_start_scripts(Path::new("/srv/my server"), "Safe Server", "overworld").unwrap();
    assert!(sh.starts_with("#!/usr/bin/env bash"));
    assert!(sh.contains("cd \"/srv/my server\""));
    assert!(bat.contains("cd /d \"/srv/my server\""));
    assert!(render_start_scripts(Path::new("/srv/bad\"path"), "Safe", "world").is_err());
    assert!(render_start_scripts(Path::new("/srv/ok"), "bad\nname", "world").is_err());
    assert!(render_start_scripts(Path::new("/srv/ok"), "Safe", "bad\0world").is_err());
}

#[test]
fn g1_atomic_provision_deterministic_rollback_and_no_overwrite() {
    let dir = TempDir::new("g1-atomic");
    let files = vec![
        ProvisionFile {
            path: "server.toml".into(),
            bytes: b"schema = 1\n".to_vec(),
            mode: 0o644,
        },
        ProvisionFile {
            path: "config/secret.toml".into(),
            bytes: b"secret = true\n".to_vec(),
            mode: 0o600,
        },
        ProvisionFile {
            path: "start-sunrise.sh".into(),
            bytes: b"#!/usr/bin/env bash\n".to_vec(),
            mode: 0o755,
        },
    ];
    let a = dir.0.join("out-a");
    let b = dir.0.join("out-b");
    let res_a = atomic_provision_dir(&a, &files).unwrap();
    let res_b = atomic_provision_dir(&b, &files).unwrap();
    assert_eq!(res_a.len(), 3);
    // Deterministic output.
    for (fa, fb) in res_a.iter().zip(res_b.iter()) {
        assert_eq!(fa.path, fb.path);
        assert_eq!(fa.sha256, fb.sha256);
        assert_eq!(fa.mode, fb.mode);
        assert_eq!(
            std::fs::read(a.join(&fa.path)).unwrap(),
            std::fs::read(b.join(&fb.path)).unwrap()
        );
    }
    assert_eq!(
        std::fs::metadata(a.join("config/secret.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // No-overwrite.
    std::fs::write(a.join("sentinel.txt"), b"keep").unwrap();
    let err = atomic_provision_dir(&a, &files).unwrap_err();
    assert_eq!(err.status, 409);
    assert_eq!(err.code, "target_exists");
    assert_eq!(std::fs::read(a.join("sentinel.txt")).unwrap(), b"keep");

    // Rollback on partial failure: second path escapes the jail, staging removed.
    let failed = dir.0.join("out-fail");
    let bad_files = vec![
        ProvisionFile {
            path: "first.txt".into(),
            bytes: b"written".to_vec(),
            mode: 0o644,
        },
        ProvisionFile {
            path: "../escape.txt".into(),
            bytes: b"evil".to_vec(),
            mode: 0o644,
        },
    ];
    let err = atomic_provision_dir(&failed, &bad_files).unwrap_err();
    assert_eq!(err.status, 400);
    assert!(!failed.exists());
    assert!(!dir.0.join("escape.txt").exists());
    let leftovers: Vec<String> = std::fs::read_dir(&dir.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with(".sunrise-setup-"))
        .collect();
    assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");

    // Duplicate file fails and rolls back.
    let dup = dir.0.join("out-dup");
    let dup_files = vec![
        ProvisionFile {
            path: "same.txt".into(),
            bytes: b"one".to_vec(),
            mode: 0o644,
        },
        ProvisionFile {
            path: "same.txt".into(),
            bytes: b"two".to_vec(),
            mode: 0o644,
        },
    ];
    let err = atomic_provision_dir(&dup, &dup_files).unwrap_err();
    assert_eq!(err.code, "duplicate_file");
    assert!(!dup.exists());
}

#[test]
fn g1_zero_command_new_or_unsafe_in_setup_sources() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lib = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(lib.contains("#![forbid(unsafe_code)]"));
    let wizard = std::fs::read_to_string(root.join("src/setup_wizard.rs")).unwrap();
    let bin = std::fs::read_to_string(root.join("src/bin/sunrise-setup.rs")).unwrap();
    assert!(bin.contains("#![forbid(unsafe_code)]"));
    for needle in ["unsafe {", "/bin/sh", "/bin/bash", "sh\", \"-c", "cmd /C"] {
        assert!(
            !wizard.contains(needle),
            "setup_wizard.rs contains {needle}"
        );
        assert!(!bin.contains(needle), "sunrise-setup.rs contains {needle}");
    }
}

#[tokio::test]
async fn g1_step1_page_has_target_browse_and_step5_progress_markup() {
    let dir = TempDir::new("g1-browse-ui");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    let (status, _, body) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Parent directory"));
    assert!(body.contains("Server folder name"));
    assert!(body.contains("Browse..."));
    assert!(body.contains("data-pick-directory=\"parent-dir-step1\""));
    assert!(body.contains("data-destination-preview"));
    assert!(!body.contains("onclick="));

    // JS wires the browse button and streaming progress without inline handlers.
    let (status, _, js) = get_req(&app, "/setup.js", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(js.contains("/wizard/pick-directory"));
    assert!(js.contains("/wizard/provision-start"));
    assert!(js.contains("/wizard/provision-progress"));
    assert!(!js.contains("onclick="));

    let (status, _, _) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/1",
        json!({"profile": "small", "mode": "vanilla", "target_dir": dir.0.join("picked").display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": []}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({"server_name": "Browse Server"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, body) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("id=\"provision-form\""));
    assert!(body.contains("id=\"provision-progress\""));
    assert!(body.contains("id=\"provision-bar\""));
    assert!(body.contains("data-pick-directory=\"parent-dir-provision\""));
    assert!(body.contains("destination-preview-provision"));
    assert!(body.contains("Browse..."));
    assert!(!body.contains("onclick="));
}

#[tokio::test]
async fn g1_parent_dir_folder_name_join_validation_and_existing_error() {
    let dir = TempDir::new("g1-folder-name");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;

    let (status, _, page) = get_req(&app, "/wizard", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("name=\"parent_dir\""));
    assert!(page.contains("name=\"folder_name\""));
    assert!(page.contains("value=\"my-sunrise-server\""));
    assert!(page.contains("destination-preview-step1"));

    for bad in [
        "", ".", "..", "../evil", "a/b", "a\\b", ".hidden", "bad name", "foo..bar",
    ] {
        let (status, _, v) = post_json(
            &app,
            &cookie,
            &csrf,
            "/api/setup/step/1",
            json!({
                "profile": "small",
                "mode": "vanilla",
                "parent_dir": dir.0.display().to_string(),
                "folder_name": bad
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {v}");
        assert_eq!(v["code"], "invalid_folder_name", "{bad:?}: {v}");
    }
    assert!(!dir.0.join("evil").exists());

    let expected = dir.0.join("my-sunrise-server");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/1",
        json!({
            "profile": "small",
            "mode": "vanilla",
            "parent_dir": dir.0.display().to_string(),
            "folder_name": "my-sunrise-server"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["parent_dir"], dir.0.display().to_string());
    assert_eq!(v["folder_name"], "my-sunrise-server");
    assert_eq!(v["target_dir"], expected.display().to_string());

    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/2",
        json!({"plugins": []}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "world"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({"server_name": "Folder Join Server"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let taken = dir.0.join("taken");
    std::fs::create_dir_all(&taken).unwrap();
    std::fs::write(taken.join("keep.txt"), b"keep").unwrap();
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/5",
        json!({
            "parent_dir": dir.0.display().to_string(),
            "folder_name": "taken"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "target_exists");
    let message = v["error"].as_str().unwrap();
    assert!(message.contains("already exists"), "{message}");
    assert!(message.contains("Server folder name"), "{message}");
    assert_eq!(std::fs::read(taken.join("keep.txt")).unwrap(), b"keep");

    let empty = dir.0.join("empty-folder");
    std::fs::create_dir_all(&empty).unwrap();
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/5",
        json!({
            "parent_dir": dir.0.display().to_string(),
            "folder_name": "empty-folder"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["target_dir"], empty.display().to_string());
    assert!(empty.join("server.toml").is_file());
    assert!(empty.join("data").join("panel.sqlite").is_file());
}

#[tokio::test]
async fn g1_pick_directory_requires_session_csrf_and_same_origin() {
    let dir = TempDir::new("g1-pick-guard");
    let (_wizard, app, token) = default_wizard(&dir);
    let (cookie, csrf) = bootstrap(&app, &token).await;

    let (status, _, _) = post_json(&app, "", "", "/wizard/pick-directory", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = post_json(&app, &cookie, "", "/wizard/pick-directory", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_json(
        &app,
        &cookie,
        "wrong-csrf",
        "/wizard/pick-directory",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let req = Request::builder()
        .method("POST")
        .uri("/wizard/pick-directory")
        .header("host", host())
        .header("origin", "http://evil.example")
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .header("x-sunrise-csrf", &csrf)
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let req = Request::builder()
        .method("POST")
        .uri("/wizard/pick-directory")
        .header("host", host())
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .header("x-sunrise-csrf", &csrf)
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

fn progress_get(path: &str, cookie: &str, csrf: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host())
        .header("origin", origin())
        .header("cookie", cookie)
        .header("x-sunrise-csrf", csrf)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn g1_async_provision_progress_and_dawn_completion() {
    let artifact = b"async-progress-smod-bytes";
    let catalog = custom_catalog(artifact);
    let dir = TempDir::new("g1-async-provision");
    let offline = dir.0.join("offline");
    std::fs::create_dir_all(&offline).unwrap();
    std::fs::write(offline.join("test-mod.smod"), artifact).unwrap();
    let mut opts = SetupOptions::new(PORT, dir.0.join("work"));
    opts.catalog = catalog;
    opts.offline_catalog_dir = Some(offline);
    let (_wizard, app, token) = new_wizard(&dir, opts);
    let (cookie, csrf) = bootstrap(&app, &token).await;
    advance_to_step3(&app, &cookie, &csrf).await;
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/3",
        json!({"kind": "new", "level_name": "async-world"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/api/setup/step/4",
        json!({
            "server_name": "Async Sunrise",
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
    let target = dir.0.join("async-out");

    let (status, _, v) = post_json(
        &app,
        &cookie,
        &csrf,
        "/wizard/provision-start",
        json!({"target_dir": target.display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let job = v["job"].as_str().unwrap().to_string();
    assert!(job.len() >= 16);

    let progress_path = format!("/wizard/provision-progress?job={job}");
    let req = Request::builder()
        .method("GET")
        .uri(&progress_path)
        .header("host", host())
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let req = Request::builder()
        .method("GET")
        .uri(&progress_path)
        .header("host", host())
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut last = Value::Null;
    for _ in 0..400 {
        let (status, _, body) = send(&app, progress_get(&progress_path, &cookie, &csrf)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        last = serde_json::from_str(&body).unwrap();
        assert_eq!(last["ok"], true);
        assert!(last["progress"].as_u64().unwrap() <= 100);
        if last["done"].as_bool() == Some(true) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert_eq!(last["done"], true, "{last}");
    assert_eq!(last["status"], "complete", "{last}");
    assert_eq!(last["progress"], 100, "{last}");
    assert_eq!(
        last["message"].as_str().unwrap(),
        "Provisioning complete",
        "{last}"
    );
    assert_eq!(
        last["result"]["target_dir"].as_str().unwrap(),
        target.to_str().unwrap()
    );
    assert!(
        last["result"]["admin_token"]
            .as_str()
            .unwrap()
            .starts_with("sr_live_")
    );

    let complete_path = format!("/wizard/complete?job={job}");
    let req = Request::builder()
        .method("GET")
        .uri(&complete_path)
        .header("host", host())
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, headers, html) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(headers.get("set-cookie").is_some());
    for needle in [
        "Provisioning complete",
        "Next Steps",
        "Copy Token",
        "data-copy=",
        "class=\"card\"",
        "class=\"steps\"",
        "<details",
        "file-list",
        "Open Panel",
    ] {
        assert!(html.contains(needle), "summary missing {needle}");
    }
    assert!(!html.contains("onclick="));
    assert!(!html.contains("<ul><li>"));

    let (status, _, _) = get_req(&app, "/api/setup/state", Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(target.join("start-sunrise.sh").is_file());
    assert!(target.join("data/panel.sqlite").is_file());

    let (status, _, css) = get_req(&app, "/setup.css", None).await;
    assert_eq!(status, StatusCode::OK);
    for needle in [
        "#171b2e",
        "#f97316",
        "#fbbf24",
        "linear-gradient",
        ".progress-bar",
        ".btn-secondary",
    ] {
        assert!(css.contains(needle), "setup.css missing {needle}");
    }
}

#[test]
fn g1_start_script_missing_server_guides_and_falls_back_to_panel() {
    let dir = TempDir::new("g1-start-script");
    let (sh, bat) = render_start_scripts(&dir.0, "Safe Server", "overworld").unwrap();
    assert!(sh.contains("sunrise-server"));
    assert!(sh.contains("sunrise-starter"));
    assert!(sh.contains("sunrise-panel serve --data-dir"));
    assert!(sh.contains("--dir \"$DIR\" run"));
    assert!(bat.contains("Sunrise server binary was not found"));
    assert!(bat.contains("sunrise-starter"));
    assert!(bat.contains("sunrise-panel.exe serve"));

    let script = dir.0.join("start-sunrise.sh");
    std::fs::write(&script, &sh).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = std::process::Command::new("/bin/bash")
        .arg(&script)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("Sunrise server binary was not found"),
        "{stdout}"
    );
    assert!(stdout.contains("sunrise-starter"), "{stdout}");
    assert!(stdout.contains("sunrise-panel was not found"), "{stdout}");
    assert!(!stdout.contains("No such file or directory"), "{stdout}");
    assert!(!stderr.contains("No such file or directory"), "{stderr}");

    let panel_dir = dir.0.join("panel-fallback");
    std::fs::create_dir_all(&panel_dir).unwrap();
    let fake_panel = panel_dir.join("sunrise-panel");
    std::fs::write(&fake_panel, "#!/bin/sh\necho \"panel args: $*\"\n").unwrap();
    std::fs::set_permissions(&fake_panel, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (sh2, _) = render_start_scripts(&panel_dir, "Safe Server", "overworld").unwrap();
    let panel_script = panel_dir.join("start-sunrise.sh");
    std::fs::write(&panel_script, sh2).unwrap();
    std::fs::set_permissions(&panel_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = std::process::Command::new("/bin/bash")
        .arg(&panel_script)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Found sunrise-panel"), "{stdout}");
    assert!(stdout.contains("serve --data-dir"), "{stdout}");
    assert!(stdout.contains("127.0.0.1:8130"), "{stdout}");

    // A server binary next to the script launches the server with a panel hint.
    let server_dir = dir.0.join("server-present");
    std::fs::create_dir_all(&server_dir).unwrap();
    let fake_server = server_dir.join("sunrise-server");
    std::fs::write(&fake_server, "#!/bin/sh\necho \"server args: $*\"\n").unwrap();
    std::fs::set_permissions(&fake_server, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(server_dir.join("panel.toml"), "bind = \"127.0.0.1:8130\"\n").unwrap();
    let (sh3, _) = render_start_scripts(&server_dir, "Safe Server", "overworld").unwrap();
    let server_script = server_dir.join("start-sunrise.sh");
    std::fs::write(&server_script, sh3).unwrap();
    let out = std::process::Command::new("/bin/bash")
        .arg(&server_script)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Launch the panel separately"), "{stdout}");
    assert!(
        stdout.contains(&format!("server args: --dir {} run", server_dir.display())),
        "{stdout}"
    );
}
