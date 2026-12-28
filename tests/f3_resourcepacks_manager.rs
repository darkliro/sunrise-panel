mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{TempDir, fixture_state, router, send, test_config};
use serde_json::{Value, json};
use sunrise_panel::config::Config;
use sunrise_panel::rbac::{self, Permission, Role};
use sunrise_panel::resourcepacks;
use sunrise_panel::state::AppState;
use sunrise_panel::store::sha256_hex;
use sunrise_panel::wire::{ActionKind, ActionRequest, DangerLevel};
use tower::ServiceExt;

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

fn remcmeta(description: &str) -> String {
    json!({
        "pack": {
            "pack_format": 34,
            "description": description
        }
    })
    .to_string()
}

fn resourcepack_zip(description: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let meta = remcmeta(description);
    let mut entries = vec![file_entry("pack.mcmeta", meta.as_bytes())];
    entries.extend(extra.iter().map(|(name, data)| file_entry(name, data)));
    build_zip(&entries)
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("test", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn token_prefix(token: &str) -> &str {
    let mut parts = token.split('_');
    parts.next();
    parts.next();
    parts.next().unwrap_or("")
}

fn post_json(uri: &str, body: &Value, bearer: &str) -> Request<Body> {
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

fn get_with_bearer(uri: &str, bearer: &str) -> Request<Body> {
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

fn issue_step_up(state: &AppState, bearer: &str, body: &Value, rev: u64) -> String {
    let req: ActionRequest = serde_json::from_value(body.clone()).expect("action request");
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let kind = req.kind;
    let kind_str = serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap();
    state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(bearer)),
            &kind_str,
            &fp,
            Some(rev),
            180,
        )
        .unwrap()
}

fn action_body(
    kind: &str,
    server_id: &str,
    input: Value,
    rev: u64,
    idem: &str,
    reason: Option<&str>,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": "resourcepacks.panel",
        "action_id": "action",
        "kind": kind,
        "target": {"kind": "server", "server_id": server_id},
        "expected_revision": rev,
        "idempotency_key": idem,
        "reason": reason,
        "input": input,
    })
}

async fn post_action(app: &axum::Router, body: &Value, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(
        app,
        post_json(
            "/api/v1/panels/resourcepacks.panel/actions/action",
            body,
            bearer,
        ),
    )
    .await;
    let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, json)
}

async fn post_action_with_step(
    state: &AppState,
    app: &axum::Router,
    bearer: &str,
    mut body: Value,
    rev: u64,
) -> (StatusCode, Value) {
    let token = issue_step_up(state, bearer, &body, rev);
    body["step_up_token"] = json!(token);
    post_action(app, &body, bearer).await
}

fn tree_snapshot(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else {
                continue;
            };
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().to_string();
            if ft.is_symlink() {
                out.push((format!("LINK:{rel}"), Vec::new()));
            } else if ft.is_dir() {
                walk(base, &p, out);
            } else if ft.is_file() {
                out.push((rel, std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out.sort();
    out
}

fn upload_input(server_id: &str, filename: &str, zip: &[u8], base_sha: &str) -> Value {
    json!({
        "kind": "resource_pack_upload",
        "server_id": server_id,
        "filename": filename,
        "content_b64": b64_encode(zip),
        "base_sha256": base_sha,
    })
}

fn props_path(state: &AppState, server_id: &str) -> std::path::PathBuf {
    state
        .server_data_root()
        .join(server_id)
        .join("server.properties")
}

#[test]
fn f3_policy_rbac_closed_actions_sha1_and_headers() {
    assert_eq!(
        Permission::PanelResourcepacksRead.as_str(),
        "panel.resourcepacks.read"
    );
    assert_eq!(
        Permission::PanelResourcepacksManage.as_str(),
        "panel.resourcepacks.manage"
    );
    assert!(Role::Admin.has(Permission::PanelResourcepacksRead));
    assert!(Role::Admin.has(Permission::PanelResourcepacksManage));
    assert!(Role::Owner.has(Permission::PanelResourcepacksRead));
    assert!(Role::Owner.has(Permission::PanelResourcepacksManage));
    assert!(!Role::Viewer.has(Permission::PanelResourcepacksRead));
    assert!(!Role::Moderator.has(Permission::PanelResourcepacksRead));
    assert!(!Role::Moderator.has(Permission::PanelResourcepacksManage));
    assert!(!Permission::PanelResourcepacksRead.requires_explicit_target_scope());
    assert!(Permission::PanelResourcepacksManage.requires_explicit_target_scope());
    assert_eq!(
        Permission::parse("panel.resourcepacks.read"),
        Some(Permission::PanelResourcepacksRead)
    );
    assert_eq!(
        Permission::parse("panel.resourcepacks.manage"),
        Some(Permission::PanelResourcepacksManage)
    );

    for kind in [
        ActionKind::ResourcePackUpload,
        ActionKind::ResourcePackActivate,
        ActionKind::ResourcePackExternalUrlSet,
        ActionKind::ResourcePackRemove,
        ActionKind::ResourcePackRollback,
    ] {
        assert_eq!(
            rbac::action_permission(kind),
            Some(Permission::PanelResourcepacksManage)
        );
        let policy = rbac::base_action_policy(kind);
        assert_eq!(policy.danger, DangerLevel::Destructive);
        assert!(policy.requires_reason);
        assert!(policy.requires_step_up);
    }

    assert_eq!(
        resourcepacks::sha1_hex(b""),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        resourcepacks::sha1_hex(b"abc"),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        resourcepacks::sha1_hex(b"The quick brown fox jumps over the lazy dog"),
        "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
    );

    let cd = resourcepacks::content_disposition("\"><script>.zip\r\nX-Evil: 1");
    assert!(cd.starts_with("attachment; filename=\""));
    assert!(cd.contains("filename*=UTF-8''"));
    assert!(!cd.contains('\r'));
    assert!(!cd.contains('\n'));
    let fallback = cd
        .split("filename=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap();
    assert!(fallback.ends_with(".zip"));
    assert!(!fallback.contains('<') && !fallback.contains('>'));
    assert!(!fallback.contains(';') && !fallback.contains('\\'));
    assert!(!fallback.contains('/') && !fallback.contains(' '));
    assert!(
        fallback
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    );
    assert_eq!(
        resourcepacks::content_disposition("plain.zip"),
        "attachment; filename=\"plain.zip\"; filename*=UTF-8''plain.zip"
    );

    for bad in [
        "",
        "../evil.zip",
        "a/b.zip",
        "a\\b.zip",
        "evil.txt",
        "a\0b.zip",
        "a\nb.zip",
    ] {
        assert!(
            resourcepacks::validate_upload_filename(bad).is_err(),
            "filename should reject {bad:?}"
        );
    }
    assert!(resourcepacks::validate_upload_filename("\"><script>.zip").is_ok());
}

#[test]
fn f3_ssrf_negative_matrix_and_redirect_revalidation() {
    let allow = vec![
        "github.com".to_string(),
        "cdn.example.com".to_string(),
        "127.0.0.1".to_string(),
        "2130706433".to_string(),
        "0x7f.0.0.1".to_string(),
        "169.254.169.254".to_string(),
        "10.0.0.1".to_string(),
        "100.64.0.1".to_string(),
        "::1".to_string(),
        "::ffff:127.0.0.1".to_string(),
        "fc00::1".to_string(),
        "fe80::1".to_string(),
        "2002::1".to_string(),
        "2001::1".to_string(),
        "64:ff9b::1".to_string(),
        "localhost".to_string(),
    ];
    let bad_urls = [
        "http://github.com/pack.zip",
        "file:///etc/passwd",
        "https://user@github.com/pack.zip",
        "https://github.com/pack.zip#frag",
        "https://github.com/pack.zip\r\nX: y",
        "https://127.0.0.1/pack.zip",
        "https://2130706433/pack.zip",
        "https://0x7f.0.0.1/pack.zip",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/pack.zip",
        "https://100.64.0.1/pack.zip",
        "https://[::1]/pack.zip",
        "https://[::ffff:127.0.0.1]/pack.zip",
        "https://[fc00::1]/pack.zip",
        "https://[fe80::1]/pack.zip",
        "https://[fe80::1%25eth0]/pack.zip",
        "https://[2002::1]/pack.zip",
        "https://[2001::1]/pack.zip",
        "https://[64:ff9b::1]/pack.zip",
        "https://localhost/pack.zip",
        "https://github.com.evil.test/pack.zip",
        &format!("https://github.com/{}", "a".repeat(2100)),
    ];
    for url in bad_urls {
        assert!(
            resourcepacks::parse_https_url(url, &allow).is_err(),
            "URL should be rejected: {url:?}"
        );
    }
    let ok = resourcepacks::parse_https_url("https://github.com/Sunrise/pack.zip?raw=1", &allow)
        .unwrap();
    assert_eq!(ok.host, "github.com");
    assert_eq!(ok.port, 443);
    assert_eq!(ok.path_and_query, "/Sunrise/pack.zip?raw=1");
    let cdn = resourcepacks::parse_https_url("https://cdn.example.com/pack.zip", &allow).unwrap();
    assert_eq!(cdn.host, "cdn.example.com");

    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "ff02::1",
        "2002::1",
        "2001::1",
        "64:ff9b::1",
    ] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(
            resourcepacks::is_blocked_ip(ip),
            "IP should be blocked: {ip}"
        );
    }
    for ip in ["93.184.216.34", "2606:4700:4700::1111"] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(!resourcepacks::is_blocked_ip(ip), "public IP allowed: {ip}");
    }

    assert!(resourcepacks::resolve_public_addrs("127.0.0.1", 443).is_err());

    let base = resourcepacks::parse_https_url("https://github.com/a/pack.zip", &allow).unwrap();
    assert!(
        resourcepacks::resolve_redirect_url(&base, "https://127.0.0.1/evil.zip", &allow).is_err()
    );
    assert!(
        resourcepacks::resolve_redirect_url(&base, "https://169.254.169.254/evil", &allow).is_err()
    );
    assert!(
        resourcepacks::resolve_redirect_url(&base, "http://github.com/evil.zip", &allow).is_err()
    );
    assert!(resourcepacks::resolve_redirect_url(&base, "//127.0.0.1/evil.zip", &allow).is_err());
    assert!(
        resourcepacks::resolve_redirect_url(&base, "https://github.com/../evil.zip", &allow)
            .is_err()
    );
    let next = resourcepacks::resolve_redirect_url(&base, "/b/pack.zip", &allow).unwrap();
    assert_eq!(next.url, "https://github.com/b/pack.zip");
    assert!(
        resourcepacks::fetch_external_archive("https://127.0.0.1/pack.zip", &allow, 1024).is_err()
    );
    assert!(!resourcepacks::ResourcepacksManager::default().external_fetch_enabled());
}

#[tokio::test]
async fn f3_hosted_upload_download_headers_rbac_and_active_delete_block() {
    let (_dir, state) = fixture_state("f3-hosted");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_net = bearer_token(&state, "admin", "network", "");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");
    let moderator_smp = bearer_token(&state, "moderator", "server", "smp-main");
    let owner_net = bearer_token(&state, "owner", "network", "");

    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/resource-packs", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "page={page}");
    assert!(page.contains("Resource Packs Manager"));
    assert!(page.contains("External URL form"));
    assert!(page.contains("Preview diff"));
    assert!(page.contains("Rollback"));
    assert!(page.contains("reconnect"));
    assert!(page.contains("external fetch disabled"));
    let (status, _, _) = send(
        &app,
        get_with_bearer("/servers/smp-main/resource-packs", &admin_net),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for tok in [&viewer_smp, &moderator_smp] {
        let (status, _, _) = send(
            &app,
            get_with_bearer("/servers/smp-main/resource-packs", tok),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/resource-packs", &owner_net),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "page={page}");
    let (status, _, body) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/resource-packs", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["resourcepacks"]["server_id"], "smp-main");
    assert_eq!(view["resourcepacks"]["external_fetch_enabled"], false);
    assert!(view["resourcepacks"]["properties_sha256"].is_string());
    let (status, _, _) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/resource-packs", &admin_net),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Route is registered through method_guard and still requires step-up.
    let zip = resourcepack_zip("pack", &[("assets/demo.txt", b"hello")]);
    let state0 = state.resourcepacks_view("smp-main").unwrap().state_sha256;
    let upload_body = json!({
        "filename": "\"><script>.zip",
        "content_b64": b64_encode(&zip),
        "base_sha256": state0,
        "reason": "upload pack",
        "expected_revision": 1,
        "idempotency_key": "idem-route-upload",
    });
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/resource-packs/upload",
            &upload_body,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "text={text}");
    assert!(text.contains("step_up_required"), "text={text}");

    // Missing reason -> 400 reason_required.
    let body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input("smp-main", "pack.zip", &zip, &state0),
        1,
        "idem-no-reason",
        None,
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, body, 1).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(out["code"], "reason_required");

    // Exact server scope required for admin network grant.
    let body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input("smp-main", "pack.zip", &zip, &state0),
        1,
        "idem-admin-net",
        Some("upload"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_net, body, 1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");

    // Audit sink unavailable -> 503 before any FS writes.
    let before = tree_snapshot(&state.server_data_root());
    let body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input("smp-main", "pack.zip", &zip, &state0),
        1,
        "idem-audit-fail",
        Some("upload"),
    );
    let token = issue_step_up(&state, &admin_smp, &body, 1);
    let mut body = body;
    body["step_up_token"] = json!(token);
    state.store.set_fail_audits(true);
    let (status, out) = post_action(&app, &body, &admin_smp).await;
    state.store.set_fail_audits(false);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "out={out}");
    assert_eq!(out["code"], "audit_unavailable");
    assert_eq!(tree_snapshot(&state.server_data_root()), before);

    // Upload with malicious filename succeeds; filename is sanitized on download.
    let body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input("smp-main", "\"><script>.zip", &zip, &state0),
        1,
        "idem-upload",
        Some("upload"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, body, 1).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 2);
    let version_id = out["result"]["version_id"].as_str().unwrap().to_string();
    assert_eq!(
        out["result"]["sha1"].as_str().unwrap(),
        resourcepacks::sha1_hex(&zip)
    );
    assert_eq!(out["result"]["sha256"].as_str().unwrap(), sha256_hex(&zip));
    assert_eq!(out["result"]["pack_format"], 34);

    let download_path = format!("/resource-packs/{version_id}/download");
    let req = get_with_bearer(&download_path, &admin_smp);
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let headers = res.headers().clone();
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "application/zip");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store");
    assert!(headers.get("content-security-policy").is_some());
    let cd = headers
        .get(CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cd.starts_with("attachment; filename=\""));
    assert!(cd.contains("filename*=UTF-8''"));
    assert!(!cd.contains("\"<script>"));
    assert!(!cd.contains('\r') && !cd.contains('\n'));
    let bytes = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(bytes.as_ref(), zip.as_slice());

    let (status, _, _) = send(&app, get_with_bearer(&download_path, &admin_net)).await;
    assert_eq!(status, StatusCode::OK);
    for tok in [&viewer_smp, &moderator_smp] {
        let (status, _, _) = send(&app, get_with_bearer(&download_path, tok)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let server_path = format!("/api/v1/servers/smp-main/resource-packs/{version_id}/download");
    let (status, _, _) = send(&app, get_with_bearer(&server_path, &admin_smp)).await;
    assert_eq!(status, StatusCode::OK);

    // Unauthenticated request on non-dev mode fails closed with 401.
    let dir = TempDir::new("f3-noauth");
    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        dev_mode: false,
        fixtures: true,
        tailscale_socket: dir.0.join("missing.sock").display().to_string(),
        ..test_config(&dir, false)
    };
    let state2 = AppState::new(cfg, "test").unwrap();
    let app2 = router(state2.clone());
    let (status, _, _) = send(&app2, common::request("GET", &download_path)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Stale expected_revision -> 409 stale_revision.
    let stale_rev_body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input(
            "smp-main",
            "other.zip",
            &zip,
            &state.resourcepacks_view("smp-main").unwrap().state_sha256,
        ),
        1,
        "idem-stale-rev",
        Some("stale revision"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, stale_rev_body, 1).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert_eq!(out["code"], "stale_revision", "out={out}");
    assert_eq!(out["current_revision"], 2, "out={out}");

    // Activate requires base_sha and step-up, then becomes active.
    let props_before = state.resourcepacks_view("smp-main").unwrap();
    let activate_body = action_body(
        "resource_pack_activate",
        "smp-main",
        json!({
            "kind": "resource_pack_activate",
            "server_id": "smp-main",
            "version_id": version_id,
            "prompt": "Join the pack",
            "require_resource_pack": true,
            "base_sha256": props_before.properties_sha256,
        }),
        2,
        "idem-activate",
        Some("activate pack"),
    );
    let (status, out) =
        post_action_with_step(&state, &app, &admin_smp, activate_body.clone(), 2).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 3);
    let snapshot_id = out["result"]["snapshot_id"].as_str().unwrap().to_string();
    let props = std::fs::read_to_string(props_path(&state, "smp-main")).unwrap();
    assert!(props.contains(&format!("/resource-packs/{version_id}/download")));
    assert!(props.contains(&format!(
        "resource-pack-sha1={}",
        resourcepacks::sha1_hex(&zip)
    )));
    assert!(props.contains("resource-pack-prompt=Join the pack"));
    assert!(props.contains("require-resource-pack=true"));

    // Stale base_sha -> 409.
    let stale_body = action_body(
        "resource_pack_activate",
        "smp-main",
        json!({
            "kind": "resource_pack_activate",
            "server_id": "smp-main",
            "version_id": version_id,
            "base_sha256": props_before.properties_sha256,
        }),
        3,
        "idem-stale-base",
        Some("stale base"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, stale_body, 3).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");

    // Active delete is blocked until server.properties points elsewhere.
    let remove_body = action_body(
        "resource_pack_remove",
        "smp-main",
        json!({
            "kind": "resource_pack_remove",
            "server_id": "smp-main",
            "version_id": version_id,
            "base_sha256": state.resourcepacks_view("smp-main").unwrap().state_sha256,
        }),
        3,
        "idem-remove-active",
        Some("remove active"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, remove_body, 3).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(out["message"].as_str().unwrap().contains("active"));

    // Move to an external HTTPS URL (fetch disabled, require=false).
    let props_view = state.resourcepacks_view("smp-main").unwrap();
    let ext_body = action_body(
        "resource_pack_external_url_set",
        "smp-main",
        json!({
            "kind": "resource_pack_external_url_set",
            "server_id": "smp-main",
            "url": "https://github.com/Sunrise/pack.zip",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "External pack",
            "require_resource_pack": false,
            "base_sha256": props_view.properties_sha256,
        }),
        3,
        "idem-external",
        Some("switch external"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, ext_body, 3).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 4);
    let props = std::fs::read_to_string(props_path(&state, "smp-main")).unwrap();
    assert!(props.contains("resource-pack=https://github.com/Sunrise/pack.zip"));
    assert!(props.contains("require-resource-pack=false"));

    // Now active delete succeeds and removes immutable archive.
    let remove_body = action_body(
        "resource_pack_remove",
        "smp-main",
        json!({
            "kind": "resource_pack_remove",
            "server_id": "smp-main",
            "version_id": version_id,
            "base_sha256": state.resourcepacks_view("smp-main").unwrap().state_sha256,
        }),
        4,
        "idem-remove",
        Some("remove old"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, remove_body, 4).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 5);
    let (status, _, _) = send(&app, get_with_bearer(&download_path, &admin_smp)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // SSR shows version filename escaped, never raw markup.
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/resource-packs", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("<script>.zip"));
    assert!(page.contains("Hosted versions"));
    assert!(page.contains(&snapshot_id));
}

#[tokio::test]
async fn f3_properties_lossless_redaction_injection_lockout_snapshot_rollback() {
    let (_dir, state) = fixture_state("f3-props");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");

    let server_dir = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(&server_dir).unwrap();
    let props_file = server_dir.join("server.properties");
    let original = concat!(
        "# Server properties comment\r\n",
        "motd=Hello Sunrise\r\n",
        "rcon.password=supersecret\r\n",
        "unknown.key=keep-me\r\n",
        "resource-pack=\r\n",
        "resource-pack-sha1=\r\n",
        "resource-pack-prompt=\r\n",
        "require-resource-pack=false\r\n",
        "\r\n",
        "# trailing comment without newline"
    );
    std::fs::write(&props_file, original).unwrap();
    std::fs::set_permissions(&props_file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        std::fs::metadata(&props_file).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let orig_sha = sha256_hex(original.as_bytes());

    // Preview diff preserves comments/order and redacts rcon.password.
    let preview = state
        .preview_resourcepack_properties(
            "smp-main",
            &resourcepacks::ServerPropertiesPatch {
                resource_pack_prompt: Some("Join our pack".into()),
                ..Default::default()
            },
            &orig_sha,
        )
        .unwrap();
    assert!(preview.diff_after.contains("# Server properties comment"));
    assert!(preview.diff_after.contains("unknown.key=keep-me"));
    assert!(preview.diff_after.contains("rcon.password=[REDACTED]"));
    assert!(!preview.diff_after.contains("supersecret"));
    assert!(!preview.diff_before.contains("supersecret"));
    let comment_pos = preview
        .diff_after
        .find("# Server properties comment")
        .unwrap();
    let motd_pos = preview.diff_after.find("motd=Hello Sunrise").unwrap();
    let rcon_pos = preview.diff_after.find("rcon.password=").unwrap();
    let unknown_pos = preview.diff_after.find("unknown.key=").unwrap();
    let prompt_pos = preview
        .diff_after
        .find("resource-pack-prompt=Join our pack")
        .unwrap();
    assert!(
        comment_pos < motd_pos
            && motd_pos < rcon_pos
            && rcon_pos < unknown_pos
            && unknown_pos < prompt_pos
    );
    assert!(preview.diff_after.contains("\r\n"));

    // Injection rejection: CR/LF/NUL/control and \u000a.
    for bad in [
        "evil\r\nop=true",
        "evil\nop=true",
        "evil\0x",
        "evil\tx",
        "evil\\u000aop=true",
        "evil\\u000Dop=true",
        "evil\\u0000op=true",
    ] {
        let err = state
            .preview_resourcepack_properties(
                "smp-main",
                &resourcepacks::ServerPropertiesPatch {
                    resource_pack_prompt: Some(bad.into()),
                    ..Default::default()
                },
                &orig_sha,
            )
            .unwrap_err();
        assert_eq!(err.status, 400, "bad={bad:?} err={err:?}");
    }

    // Stale base_sha -> 409.
    let err = state
        .preview_resourcepack_properties(
            "smp-main",
            &resourcepacks::ServerPropertiesPatch {
                require_resource_pack: Some(false),
                ..Default::default()
            },
            &"0".repeat(64),
        )
        .unwrap_err();
    assert_eq!(err.status, 409);

    // Proposed lockout guard: require-resource-pack=true without verified URL/SHA-1/pack.mcmeta.
    let err = state
        .preview_resourcepack_properties(
            "smp-main",
            &resourcepacks::ServerPropertiesPatch {
                require_resource_pack: Some(true),
                ..Default::default()
            },
            &orig_sha,
        )
        .unwrap_err();
    assert_eq!(err.status, 409);
    assert!(err.message.contains("lockout guard"), "err={err:?}");

    // External URL set with require=true and fetch disabled -> lockout guard block.
    let zip = resourcepack_zip("official pack", &[("assets/minecraft/readme.txt", b"hi")]);
    let state_sha0 = state.resourcepacks_view("smp-main").unwrap().state_sha256;
    let upload_body = action_body(
        "resource_pack_upload",
        "smp-main",
        upload_input("smp-main", "official.zip", &zip, &state_sha0),
        1,
        "idem-upload",
        Some("upload official"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, upload_body, 1).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    let version_id = out["result"]["version_id"].as_str().unwrap().to_string();
    let sha1 = out["result"]["sha1"].as_str().unwrap().to_string();

    let ext_require_body = action_body(
        "resource_pack_external_url_set",
        "smp-main",
        json!({
            "kind": "resource_pack_external_url_set",
            "server_id": "smp-main",
            "url": "https://github.com/Sunrise/pack.zip",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "require_resource_pack": true,
            "base_sha256": orig_sha,
        }),
        2,
        "idem-ext-require",
        Some("external require"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, ext_require_body, 2).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(
        out["message"].as_str().unwrap().contains("lockout guard"),
        "out={out}"
    );

    // Activate hosted pack with require=true succeeds and preserves file mode + lossless bytes.
    let activate_body = action_body(
        "resource_pack_activate",
        "smp-main",
        json!({
            "kind": "resource_pack_activate",
            "server_id": "smp-main",
            "version_id": version_id,
            "prompt": "Official pack",
            "require_resource_pack": true,
            "base_sha256": orig_sha,
        }),
        2,
        "idem-activate",
        Some("activate official"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, activate_body, 2).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 3);
    let snapshot_id = out["result"]["snapshot_id"].as_str().unwrap().to_string();
    let active_text = std::fs::read_to_string(&props_file).unwrap();
    assert!(active_text.starts_with("# Server properties comment\r\n"));
    assert!(active_text.ends_with("# trailing comment without newline"));
    assert!(active_text.contains("rcon.password=supersecret\r\n"));
    assert!(active_text.contains("unknown.key=keep-me\r\n"));
    assert!(active_text.contains("require-resource-pack=true\r\n"));
    assert!(active_text.contains(&format!("resource-pack-sha1={sha1}\r\n")));
    assert!(active_text.contains(&format!("/resource-packs/{version_id}/download")));
    assert_eq!(
        std::fs::metadata(&props_file).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(active_text.contains("\r\n"));
    // Audit entries are redacted: no raw rcon password anywhere.
    for rec in state.store.list_audit(200, None) {
        assert!(!rec.payload.contains("supersecret"), "leaked audit payload");
        assert!(!rec.summary.contains("supersecret"));
    }

    // Preview diff endpoint redacts rcon.password and returns diff.
    let props_view = state.resourcepacks_view("smp-main").unwrap();
    let preview_body = json!({
        "resource_pack_prompt": "Updated prompt",
        "base_sha256": props_view.properties_sha256,
    });
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/resource-packs/properties/preview",
            &preview_body,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "text={text}");
    assert!(!text.contains("supersecret"));
    assert!(text.contains("[REDACTED]"));
    assert!(text.contains("Updated prompt"));
    let stale_preview = json!({
        "resource_pack_prompt": "Stale",
        "base_sha256": orig_sha,
    });
    let (status, _, _) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/resource-packs/properties/preview",
            &stale_preview,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Current lockout guard: corrupt require=true URL on disk -> changes blocked.
    let corrupted: String = active_text
        .split_inclusive('\n')
        .map(|line| {
            if line.starts_with("resource-pack=") {
                "resource-pack=http://insecure.example/pack.zip\r\n".to_string()
            } else {
                line.to_string()
            }
        })
        .collect();
    std::fs::write(&props_file, &corrupted).unwrap();
    let corrupt_sha = sha256_hex(corrupted.as_bytes());
    let look = state
        .preview_resourcepack_properties(
            "smp-main",
            &resourcepacks::ServerPropertiesPatch {
                resource_pack_prompt: Some("Should fail".into()),
                ..Default::default()
            },
            &corrupt_sha,
        )
        .unwrap_err();
    assert_eq!(look.status, 409);
    assert!(look.message.contains("lockout guard"), "look={look:?}");
    // restore exact active bytes and mode
    std::fs::write(&props_file, &active_text).unwrap();
    std::fs::set_permissions(&props_file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        sha256_hex(active_text.as_bytes()),
        props_view.properties_sha256
    );

    // Change prompt via activate (creates a second snapshot), then rollback to the first snapshot.
    let activate2 = action_body(
        "resource_pack_activate",
        "smp-main",
        json!({
            "kind": "resource_pack_activate",
            "server_id": "smp-main",
            "version_id": version_id,
            "prompt": "Second prompt",
            "require_resource_pack": true,
            "base_sha256": props_view.properties_sha256,
        }),
        3,
        "idem-activate2",
        Some("activate again"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, activate2, 3).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 4);
    let snapshot2 = out["result"]["snapshot_id"].as_str().unwrap().to_string();
    assert!(
        std::fs::read_to_string(&props_file)
            .unwrap()
            .contains("resource-pack-prompt=Second prompt")
    );

    let rollback_view = state.resourcepacks_view("smp-main").unwrap();
    let rollback_body = action_body(
        "resource_pack_rollback",
        "smp-main",
        json!({
            "kind": "resource_pack_rollback",
            "server_id": "smp-main",
            "snapshot_id": snapshot_id,
            "base_sha256": rollback_view.properties_sha256,
        }),
        4,
        "idem-rollback",
        Some("rollback to original"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, rollback_body, 4).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 5);
    assert_eq!(out["result"]["restored_snapshot_id"], snapshot_id);
    assert_ne!(out["result"]["snapshot_id"], snapshot2);
    assert_eq!(std::fs::read(&props_file).unwrap(), original.as_bytes());
    assert_eq!(
        std::fs::metadata(&props_file).unwrap().permissions().mode() & 0o777,
        0o640
    );
    // SSR page lists both snapshots.
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/resource-packs", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(&snapshot_id));
    assert!(page.contains(&snapshot2));
    assert!(!page.contains("supersecret"));

    // Tampered snapshot bytes rejected with SHA-256 verification error.
    let snap_file = state
        .server_data_root()
        .join("resourcepacks/smp-main/snapshots")
        .join(&snapshot_id)
        .join("server.properties");
    std::fs::write(&snap_file, b"TAMPERED").unwrap();
    let current = state.resourcepacks_view("smp-main").unwrap();
    let tamper_body = action_body(
        "resource_pack_rollback",
        "smp-main",
        json!({
            "kind": "resource_pack_rollback",
            "server_id": "smp-main",
            "snapshot_id": snapshot_id,
            "base_sha256": current.properties_sha256,
        }),
        5,
        "idem-rollback-tamper",
        Some("tampered rollback"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, tamper_body, 5).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(out["message"].as_str().unwrap().contains("SHA-256"));
    assert_eq!(std::fs::read(&props_file).unwrap(), original.as_bytes());

    // Symlink / hardlink and parent symlink refusal.
    let outside = state.server_data_root().join("outside.properties");
    std::fs::write(&outside, b"motd=outside\n").unwrap();
    let sym_server = state.server_data_root().join("creative");
    std::fs::create_dir_all(&sym_server).unwrap();
    let sym_file = sym_server.join("server.properties");
    symlink(&outside, &sym_file).unwrap();
    let err = state.resourcepacks_view("creative").unwrap_err();
    assert_eq!(err.status, 409);
    assert!(err.message.contains("symlink"), "err={err:?}");
    std::fs::remove_file(&sym_file).unwrap();
    std::fs::hard_link(&outside, &sym_file).unwrap();
    let err = state.resourcepacks_view("creative").unwrap_err();
    assert_eq!(err.status, 409);
    assert!(err.message.contains("hardlink"), "err={err:?}");
    std::fs::remove_file(&sym_file).unwrap();

    let target_dir = state.server_data_root().join("real-parent");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(target_dir.join("server.properties"), b"motd=target\n").unwrap();
    let parent_link = state.server_data_root().join("linkparent");
    symlink(&target_dir, &parent_link).unwrap();
    let err = state.resourcepacks_view("linkparent").unwrap_err();
    assert_eq!(err.status, 409);
    assert!(err.message.contains("symlink"), "err={err:?}");
}
