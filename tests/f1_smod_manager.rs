mod common;

use std::io::Write;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::archive::{self, ArchiveLimits};
use sunrise_panel::mods;
use sunrise_panel::rbac::{self, Grant, Permission, Role, Scope, TargetScope};
use sunrise_panel::state::AppState;
use sunrise_panel::store::sha256_hex;
use sunrise_panel::wire::{ActionKind, ActionRequest, DangerLevel};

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

fn manifest(id: &str, version: &str) -> String {
    format!(
        "id = \"{id}\"\nname = \"Demo {id}\"\nversion = \"{version}\"\ndescription = \"test mod\"\nlicense = \"PolyForm-Shield-1.0.0\"\napi = \"0.2\"\nside = \"server\"\ncapabilities = [\"registries\"]\n\n[native]\ngame = \"26.3\"\nsunrise = \"72f9a5b6c515ff687ef9df646bb2b897d59b4f8c\"\n"
    )
}

fn smod_zip(id: &str, version: &str, lib_name: &str, lib_bytes: &[u8]) -> Vec<u8> {
    let manifest = manifest(id, version);
    build_zip(&[
        file_entry("sunrise-mod.toml", manifest.as_bytes()),
        file_entry(lib_name, lib_bytes),
    ])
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
    target: Value,
    input: Value,
    rev: u64,
    idem: &str,
    reason: Option<&str>,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": "mods.panel",
        "action_id": "action",
        "kind": kind,
        "target": target,
        "expected_revision": rev,
        "idempotency_key": idem,
        "reason": reason,
        "input": input,
    })
}

async fn post_action(app: &axum::Router, body: &Value, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(
        app,
        post_json("/api/v1/panels/mods.panel/actions/action", body, bearer),
    )
    .await;
    let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, json)
}

fn write_catalog(state: &AppState, temp_root: &std::path::Path, id: &str, sha256: &str) -> String {
    let path = temp_root.join("catalog.json");
    let catalog = json!({
        "schema_version": 1,
        "sdk": "8.2.0",
        "plugins": [{
            "id": id,
            "name": "Demo",
            "version": "0.1.0",
            "sha256": sha256,
            "api": "0.2",
            "sdk_tag": "v8.2.0"
        }]
    });
    std::fs::write(&path, catalog.to_string()).unwrap();
    state.set_mod_catalog_path(Some(&path.display().to_string()));
    path.display().to_string()
}

fn tree_snapshot(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().to_string();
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

#[allow(clippy::too_many_arguments)]
async fn upload_with_step(
    state: &AppState,
    app: &axum::Router,
    bearer: &str,
    server_id: &str,
    zip: &[u8],
    filename: &str,
    rev: u64,
    idem: &str,
) -> (StatusCode, Value) {
    let input = json!({
        "kind": "mod_upload_install",
        "server_id": server_id,
        "filename": filename,
        "content_b64": b64_encode(zip),
    });
    let mut body = action_body(
        "mod_upload_install",
        json!({"kind": "server", "server_id": server_id}),
        input,
        rev,
        idem,
        Some("install attested custom mod"),
    );
    let token = issue_step_up(state, bearer, &body, rev);
    body["step_up_token"] = json!(token);
    post_action(app, &body, bearer).await
}

#[test]
fn f1_archive_rejects_unsafe_entries_and_zip_bombs() {
    // Traversal, absolute, backslash, drive letter, NUL/control, duplicate, symlink, encrypted, nested.
    let traversal = build_zip(&[file_entry("../evil.so", b"x")]);
    assert!(archive::validate_zip(&traversal).is_err());
    let absolute = build_zip(&[file_entry("/etc/passwd", b"x")]);
    assert!(archive::validate_zip(&absolute).is_err());
    let drive = build_zip(&[file_entry("C:/evil.txt", b"x")]);
    assert!(archive::validate_zip(&drive).is_err());
    let backslash = build_zip(&[file_entry("src\\evil.txt", b"x")]);
    assert!(archive::validate_zip(&backslash).is_err());
    let control = build_zip(&[file_entry("bad\u{0007}.txt", b"x")]);
    assert!(archive::validate_zip(&control).is_err());
    let duplicate = build_zip(&[file_entry("a.txt", b"a"), file_entry("a.txt", b"b")]);
    assert!(archive::validate_zip(&duplicate).is_err());
    let symlink = build_zip(&[ZipEntrySpec {
        name: "link.so",
        data: b"/etc/passwd",
        method: 0,
        external_attrs: 0o120777 << 16,
        flags: 0,
    }]);
    let err = archive::validate_zip(&symlink).unwrap_err();
    assert!(err.message().contains("symlink"), "{err:?}");
    let encrypted = build_zip(&[ZipEntrySpec {
        name: "a.txt",
        data: b"a",
        method: 0,
        external_attrs: 0,
        flags: 0x0001,
    }]);
    assert!(archive::validate_zip(&encrypted).is_err());
    let nested = build_zip(&[file_entry("inner.zip", b"x")]);
    assert!(archive::validate_zip(&nested).is_err());
    let nested_smod = build_zip(&[file_entry("nested/inner.smod", b"x")]);
    assert!(archive::validate_zip(&nested_smod).is_err());

    // Compression ratio cap: 1 MiB of zeros deflates far below 1/100.
    let zeros = vec![0u8; 1024 * 1024];
    let bomb = build_zip(&[ZipEntrySpec {
        name: "bomb.bin",
        data: &zeros,
        method: 8,
        external_attrs: 0o100644 << 16,
        flags: 0,
    }]);
    let err = archive::validate_zip(&bomb).unwrap_err();
    assert!(err.message().contains("ratio") || err.message().contains("compression"));
    // Expanded total cap via explicit limits.
    let small = archive::ArchiveLimits {
        max_expanded_bytes: 16,
        ..ArchiveLimits::default()
    };
    let total_cap = build_zip(&[file_entry("a.txt", b"01234567890123456789")]);
    assert!(archive::validate_zip_with_limits(&total_cap, &small).is_err());
}

#[test]
fn f1_static_smod_validation_rejects_wasm_and_missing_native() {
    let good = smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"ELF-DEMO");
    let validated = mods::validate_smod_archive(&good).expect("valid smod");
    assert_eq!(validated.mod_id, "sunrise-demo");
    assert_eq!(validated.native_artifact, "libsunrise_demo.so");

    let missing_native = build_zip(&[file_entry(
        "sunrise-mod.toml",
        manifest("sunrise_demo", "0.1.0").as_bytes(),
    )]);
    assert!(mods::validate_smod_archive(&missing_native).is_err());

    let wasm_file = build_zip(&[
        file_entry(
            "sunrise-mod.toml",
            manifest("sunrise_demo", "0.1.0").as_bytes(),
        ),
        file_entry("libsunrise_demo.so", b"ELF"),
        file_entry("plugin.wasm", b"\0asm"),
    ]);
    assert!(mods::validate_smod_archive(&wasm_file).is_err());

    let wasm_toml = format!("{}allow_wasm = true\n", manifest("sunrise_demo", "0.1.0"));
    let wasm_manifest = build_zip(&[
        file_entry("sunrise-mod.toml", wasm_toml.as_bytes()),
        file_entry("libsunrise_demo.so", b"ELF"),
    ]);
    assert!(mods::validate_smod_archive(&wasm_manifest).is_err());

    let wasm_table = build_zip(&[
        file_entry(
            "sunrise-mod.toml",
            format!(
                "{}[wasm]\nmodule = \"x\"\n",
                manifest("sunrise_demo", "0.1.0")
            )
            .as_bytes(),
        ),
        file_entry("libsunrise_demo.so", b"ELF"),
    ]);
    assert!(mods::validate_smod_archive(&wasm_table).is_err());

    let wasm32_entry = build_zip(&[
        file_entry(
            "sunrise-mod.toml",
            manifest("sunrise_demo", "0.1.0").as_bytes(),
        ),
        file_entry("libsunrise_demo.so", b"ELF"),
        file_entry("target/wasm32-unknown-unknown/x.d", b"x"),
    ]);
    assert!(mods::validate_smod_archive(&wasm32_entry).is_err());

    let wrong_side =
        manifest("sunrise_demo", "0.1.0").replace("side = \"server\"", "side = \"client\"");
    let client_zip = build_zip(&[
        file_entry("sunrise-mod.toml", wrong_side.as_bytes()),
        file_entry("libsunrise_demo.so", b"ELF"),
    ]);
    assert!(mods::validate_smod_archive(&client_zip).is_err());

    let wrong_api = manifest("sunrise_demo", "0.1.0").replace("api = \"0.2\"", "api = \"9.9\"");
    let api_zip = build_zip(&[
        file_entry("sunrise-mod.toml", wrong_api.as_bytes()),
        file_entry("libsunrise_demo.so", b"ELF"),
    ]);
    assert!(mods::validate_smod_archive(&api_zip).is_err());
}

#[test]
fn f1_policy_rbac_destructive_default_deny_and_bounded_step_up() {
    let mod_kinds = [
        ActionKind::ModInstallCatalog,
        ActionKind::ModUploadInstall,
        ActionKind::ModEnable,
        ActionKind::ModDisable,
        ActionKind::ModUpdate,
        ActionKind::ModRemove,
        ActionKind::ModRollback,
        ActionKind::ModFleetRollout,
    ];
    for kind in mod_kinds {
        let policy = rbac::base_action_policy(kind);
        assert_eq!(policy.danger, DangerLevel::Destructive);
        assert!(policy.requires_reason);
        assert!(policy.requires_step_up);
        assert!(rbac::action_permission(kind).is_some());
    }
    let admin_server = [Grant {
        role: Role::Admin,
        scope: Scope::Server {
            server_id: "smp-main".into(),
        },
    }];
    let target = TargetScope::Server {
        server_id: "smp-main".into(),
        node_id: Some("pc-fixe".into()),
    };
    assert!(rbac::authorize(&admin_server, Permission::PanelModsRead, &target).is_ok());
    assert!(rbac::authorize(&admin_server, Permission::PanelModsManage, &target).is_ok());
    assert!(rbac::authorize(&admin_server, Permission::PanelModsRollout, &target).is_err());
    let admin_other = [Grant {
        role: Role::Admin,
        scope: Scope::Server {
            server_id: "events".into(),
        },
    }];
    assert!(rbac::authorize(&admin_other, Permission::PanelModsManage, &target).is_err());
    let moderator = [Grant {
        role: Role::Moderator,
        scope: Scope::Network,
    }];
    assert!(rbac::authorize(&moderator, Permission::PanelModsManage, &target).is_err());
    let owner_net = [Grant {
        role: Role::Owner,
        scope: Scope::Network,
    }];
    assert!(
        rbac::authorize(
            &owner_net,
            Permission::PanelModsRollout,
            &TargetScope::Network
        )
        .is_ok()
    );
    assert_eq!(
        Permission::parse("panel.mods.read"),
        Some(Permission::PanelModsRead)
    );
    assert_eq!(
        Permission::parse("panel.mods.manage"),
        Some(Permission::PanelModsManage)
    );
    assert_eq!(
        Permission::parse("panel.mods.rollout"),
        Some(Permission::PanelModsRollout)
    );
    assert_eq!(Permission::parse("panel.mods.unknown"), None);

    let (_dir, state) = fixture_state("f1-rbac");
    let session = state
        .store
        .create_session("user:owner", "owner", "network", "", 3600)
        .unwrap();
    let token = state
        .store
        .issue_step_up_ticket(
            &session.session_id,
            "user:owner",
            "mod_enable",
            "fp",
            Some(1),
            999_999,
        )
        .unwrap();
    assert!(
        state
            .store
            .consume_step_up_ticket(
                &token,
                &session.session_id,
                "user:owner",
                "mod_enable",
                "fp",
                Some(1)
            )
            .is_ok()
    );
    // Step-up tickets are single use.
    let token2 = state
        .store
        .issue_step_up_ticket(
            &session.session_id,
            "user:owner",
            "mod_enable",
            "fp2",
            Some(1),
            999_999,
        )
        .unwrap();
    assert!(state.store.expire_step_up_ticket(&token2));
    assert!(matches!(
        state.store.consume_step_up_ticket(
            &token2,
            &session.session_id,
            "user:owner",
            "mod_enable",
            "fp2",
            Some(1)
        ),
        Err(sunrise_panel::store::StepUpFailure::Expired)
    ));
}

#[tokio::test]
async fn f1_catalog_sha_mismatch_and_upload_untrusted_provenance() {
    let (dir, state) = fixture_state("f1-catalog");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let zip = smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"ELF-DEMO-A");
    let good_sha = sha256_hex(&zip);
    write_catalog(&state, &dir.0, "sunrise-demo", &good_sha);

    let server_root = state.server_data_root();
    let mods_root = server_root.join("mods");
    let before = tree_snapshot(&server_root);

    // Requested digest does not match pinned catalog -> reject and zero FS writes.
    let mut body = action_body(
        "mod_install_catalog",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({
            "kind": "mod_install_catalog",
            "server_id": "smp-main",
            "mod_id": "sunrise_clearlag",
            "sha256": "0".repeat(64),
            "content_b64": b64_encode(&zip),
        }),
        1,
        "idem-catalog-bad-sha",
        Some("catalog install"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(tree_snapshot(&server_root), before);
    assert!(!mods_root.join("smp-main").exists());

    // Catalog digest matches, but supplied artifact bytes don't -> reject, zero FS writes.
    let mut body = action_body(
        "mod_install_catalog",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({
            "kind": "mod_install_catalog",
            "server_id": "smp-main",
            "mod_id": "sunrise_demo",
            "sha256": good_sha,
            "content_b64": b64_encode(&smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"TAMPER")),
        }),
        1,
        "idem-catalog-tampered-bytes",
        Some("catalog install"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(tree_snapshot(&server_root), before);

    // Custom upload of an archive whose manifest id matches a catalog mod stays untrusted.
    let (status, out) = upload_with_step(
        &state,
        &app,
        &admin,
        "smp-main",
        &zip,
        "sunrise-demo.smod",
        1,
        "idem-upload-untrusted",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["result"]["mod"]["provenance"], "untrusted");
    let view = state.mods_view("smp-main");
    assert_eq!(view.installed.len(), 1);
    assert_eq!(view.installed[0].provenance, mods::ModProvenance::Untrusted);
    assert_eq!(view.installed[0].mod_id, "sunrise-demo");
    assert!(view.pending_restart);
    assert!(view.applied.is_empty());

    // Catalog install with matching bytes yields catalog provenance and canonical id.
    let (status, out2) = {
        let mut body = action_body(
            "mod_install_catalog",
            json!({"kind": "server", "server_id": "smp-main"}),
            json!({
                "kind": "mod_install_catalog",
                "server_id": "smp-main",
                "mod_id": "sunrise_demo",
                "sha256": good_sha,
                "content_b64": b64_encode(&zip),
            }),
            2,
            "idem-catalog-good",
            Some("catalog install"),
        );
        let token = issue_step_up(&state, &admin, &body, 2);
        body["step_up_token"] = json!(token);
        post_action(&app, &body, &admin).await
    };
    assert_eq!(status, StatusCode::OK, "out={out2}");
    assert_eq!(out2["result"]["mod"]["provenance"], "catalog");
    assert_eq!(out2["result"]["mod"]["mod_id"], "sunrise-demo");
    assert_eq!(out2["result"]["pending_restart"], true);

    // Desired vs applied: pending clears only when runtime reports the matching active set.
    assert!(!state.report_applied_mods("smp-main", &["sunrise-other".into()]));
    assert!(state.mods_view("smp-main").pending_restart);
    assert!(state.report_applied_mods(
        "smp-main",
        &[format!(
            "sunrise-demo@{}",
            out2["result"]["mod"]["archive_sha256"].as_str().unwrap()
        )]
    ));
    assert!(!state.mods_view("smp-main").pending_restart);
    // Disable makes desired diverge from runtime again.
    let mut dis = action_body(
        "mod_disable",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({"kind": "mod_disable", "server_id": "smp-main", "mod_id": "sunrise-demo"}),
        3,
        "idem-disable",
        Some("disable mod"),
    );
    let token = issue_step_up(&state, &admin, &dis, 3);
    dis["step_up_token"] = json!(token);
    let (status, out3) = post_action(&app, &dis, &admin).await;
    assert_eq!(status, StatusCode::OK, "out={out3}");
    assert_eq!(out3["result"]["pending_restart"], true);
    assert!(state.mods_view("smp-main").pending_restart);
}

#[tokio::test]
async fn f1_step_up_reason_audit_failure_and_cas() {
    let (dir, state) = fixture_state("f1-auth");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let zip = smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"ELF-DEMO-A");
    let sha = sha256_hex(&zip);
    write_catalog(&state, &dir.0, "sunrise-demo", &sha);

    let input = json!({
        "kind": "mod_upload_install",
        "server_id": "smp-main",
        "filename": "demo.smod",
        "content_b64": b64_encode(&zip),
    });
    let target = json!({"kind": "server", "server_id": "smp-main"});

    // Missing reason -> 400 reason_required.
    let body = action_body(
        "mod_upload_install",
        target.clone(),
        input.clone(),
        1,
        "idem-noreason",
        None,
    );
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(out["code"], "reason_required");

    // Missing step-up -> 403 step_up_required.
    let body = action_body(
        "mod_upload_install",
        target.clone(),
        input.clone(),
        1,
        "idem-nostep",
        Some("install mod"),
    );
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");
    assert_eq!(out["code"], "step_up_required");

    // Expired step-up -> 403.
    let mut body = action_body(
        "mod_upload_install",
        target.clone(),
        input.clone(),
        1,
        "idem-expired",
        Some("install mod"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    assert!(state.store.expire_step_up_ticket(&token));
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");
    assert_eq!(out["code"], "step_up_required");

    // Audit sink failure -> 503 with zero filesystem writes.
    let before = tree_snapshot(&state.server_data_root());
    let mut body = action_body(
        "mod_upload_install",
        target.clone(),
        input.clone(),
        1,
        "idem-audit-fail",
        Some("install mod"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    body["step_up_token"] = json!(token);
    state.store.set_fail_audits(true);
    let (status, out) = post_action(&app, &body, &admin).await;
    state.store.set_fail_audits(false);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "out={out}");
    assert_eq!(out["code"], "audit_unavailable");
    assert_eq!(tree_snapshot(&state.server_data_root()), before);
    assert!(state.mods_view("smp-main").installed.is_empty());

    // Moderator lacks panel.mods.manage -> 403 forbidden.
    let moderator_net = bearer_token(&state, "moderator", "network", "");
    let (status, out) = upload_with_step(
        &state,
        &app,
        &moderator_net,
        "smp-main",
        &zip,
        "demo.smod",
        1,
        "idem-mod-denied",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");

    // Install succeeds at revision 1 -> 2.
    let mut body = action_body(
        "mod_upload_install",
        target.clone(),
        input.clone(),
        1,
        "idem-cas-first",
        Some("install mod"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 2);

    // Reusing stale expected_revision -> 409 stale_revision.
    let mut stale = action_body(
        "mod_upload_install",
        target,
        input,
        1,
        "idem-cas-stale",
        Some("install mod stale"),
    );
    let token = issue_step_up(&state, &admin, &stale, 1);
    stale["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &stale, &admin).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert_eq!(out["code"], "stale_revision");
    assert_eq!(out["current_revision"], 2);
}

#[tokio::test]
async fn f1_snapshot_rollback_exact_bytes_and_tamper_rejected() {
    let (dir, state) = fixture_state("f1-rollback");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let zip_a = smod_zip(
        "sunrise_demo",
        "0.1.0",
        "libsunrise_demo.so",
        b"AAAA-v1-bytes",
    );
    let zip_b = smod_zip(
        "sunrise_demo",
        "0.1.0",
        "libsunrise_demo.so",
        b"BBBB-v2-bytes",
    );
    let sha_a = sha256_hex(&zip_a);
    write_catalog(&state, &dir.0, "sunrise-demo", &sha_a);

    let lib_path = state
        .server_data_root()
        .join("mods/smp-main/files/sunrise-demo/libsunrise_demo.so");

    // Install v1 at rev 1 -> snapshot S1 (pre empty).
    let mut body = action_body(
        "mod_upload_install",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({
            "kind": "mod_upload_install",
            "server_id": "smp-main",
            "filename": "demo.smod",
            "content_b64": b64_encode(&zip_a),
        }),
        1,
        "idem-v1",
        Some("install v1"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(std::fs::read(&lib_path).unwrap(), b"AAAA-v1-bytes");
    let snap_s2_id = {
        // Install v2 at rev 2 -> snapshot S2 captures v1 bytes.
        let mut body = action_body(
            "mod_upload_install",
            json!({"kind": "server", "server_id": "smp-main"}),
            json!({
                "kind": "mod_upload_install",
                "server_id": "smp-main",
                "filename": "demo.smod",
                "content_b64": b64_encode(&zip_b),
            }),
            2,
            "idem-v2",
            Some("install v2"),
        );
        let token = issue_step_up(&state, &admin, &body, 2);
        body["step_up_token"] = json!(token);
        let (status, out) = post_action(&app, &body, &admin).await;
        assert_eq!(status, StatusCode::OK, "out={out}");
        assert_eq!(std::fs::read(&lib_path).unwrap(), b"BBBB-v2-bytes");
        out["result"]["snapshot_id"].as_str().unwrap().to_string()
    };

    // Rollback to S2 at rev 3 restores exact prior bytes.
    let mut body = action_body(
        "mod_rollback",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({
            "kind": "mod_rollback",
            "server_id": "smp-main",
            "snapshot_id": snap_s2_id,
        }),
        3,
        "idem-rollback",
        Some("rollback to v1"),
    );
    let token = issue_step_up(&state, &admin, &body, 3);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(std::fs::read(&lib_path).unwrap(), b"AAAA-v1-bytes");
    assert_eq!(out["result"]["restored_snapshot_id"], snap_s2_id);
    assert_eq!(
        state.mods_view("smp-main").installed[0].archive_sha256,
        sha_a
    );

    // Tamper snapshot bytes -> rollback rejected 409 and active files untouched.
    let tamper_path = state
        .server_data_root()
        .join("mods/smp-main/snapshots")
        .join(&snap_s2_id)
        .join("files/sunrise-demo/libsunrise_demo.so");
    std::fs::write(&tamper_path, b"TAMPERED").unwrap();
    let before = tree_snapshot(&state.server_data_root().join("mods/smp-main/files"));
    let mut body = action_body(
        "mod_rollback",
        json!({"kind": "server", "server_id": "smp-main"}),
        json!({
            "kind": "mod_rollback",
            "server_id": "smp-main",
            "snapshot_id": snap_s2_id,
        }),
        4,
        "idem-rollback-tampered",
        Some("rollback tampered"),
    );
    let token = issue_step_up(&state, &admin, &body, 4);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert_eq!(
        tree_snapshot(&state.server_data_root().join("mods/smp-main/files")),
        before
    );
    assert_eq!(std::fs::read(&lib_path).unwrap(), b"AAAA-v1-bytes");
}

#[tokio::test]
async fn f1_canary_fleet_rollout_aborts_and_rolls_back_on_probe_failure() {
    let (dir, state) = fixture_state("f1-fleet");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let owner = bearer_token(&state, "owner", "network", "");
    let zip = smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"ELF-FLEET");
    let sha = sha256_hex(&zip);
    write_catalog(&state, &dir.0, "sunrise-demo", &sha);

    // Admin cannot rollout (Owner network only).
    let mut denied = action_body(
        "mod_fleet_rollout",
        json!({"kind": "panel"}),
        json!({
            "kind": "mod_fleet_rollout",
            "mod_id": "sunrise-demo",
            "sha256": sha,
            "targets": ["smp-main", "events"],
            "content_b64": b64_encode(&zip),
        }),
        1,
        "idem-fleet-denied",
        Some("fleet rollout denied"),
    );
    let token = issue_step_up(&state, &admin, &denied, 1);
    denied["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &denied, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");

    // Probe failure on canary aborts and rolls back both canary and remaining targets.
    state.set_mod_probe_failure("smp-main", true);
    let mut body = action_body(
        "mod_fleet_rollout",
        json!({"kind": "panel"}),
        json!({
            "kind": "mod_fleet_rollout",
            "mod_id": "sunrise-demo",
            "sha256": sha,
            "targets": ["smp-main", "events"],
            "content_b64": b64_encode(&zip),
        }),
        1,
        "idem-fleet-probe-fail",
        Some("fleet rollout"),
    );
    let token = issue_step_up(&state, &owner, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &owner).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(out["message"].as_str().unwrap_or("").contains("probe"));
    assert!(state.mods_view("smp-main").installed.is_empty());
    assert!(state.mods_view("events").installed.is_empty());
    assert!(!state.mods_view("smp-main").pending_restart);
    let rollout = state.latest_mod_rollout().expect("rollout record");
    assert_eq!(rollout.status, "aborted");
    assert!(rollout.rolled_back);
    assert_eq!(rollout.failed_target.as_deref(), Some("smp-main"));
    assert_eq!(rollout.applied_targets, vec!["smp-main".to_string()]);

    // Healthy rollout applies sequentially canary first.
    state.set_mod_probe_failure("smp-main", false);
    let mut body = action_body(
        "mod_fleet_rollout",
        json!({"kind": "panel"}),
        json!({
            "kind": "mod_fleet_rollout",
            "mod_id": "sunrise-demo",
            "sha256": sha,
            "targets": ["smp-main", "events"],
            "content_b64": b64_encode(&zip),
        }),
        1,
        "idem-fleet-ok",
        Some("fleet rollout"),
    );
    let token = issue_step_up(&state, &owner, &body, 1);
    body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &body, &owner).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(state.mods_view("smp-main").installed.len(), 1);
    assert_eq!(state.mods_view("events").installed.len(), 1);
    let rollout = state.latest_mod_rollout().expect("rollout record");
    assert_eq!(rollout.status, "completed");
    assert_eq!(
        rollout.applied_targets,
        vec!["smp-main".to_string(), "events".to_string()]
    );
    assert_eq!(
        state.mods_view("events").installed[0].mod_id,
        "sunrise-demo"
    );
    assert!(state.mods_view("smp-main").pending_restart);
    assert!(state.mods_view("events").pending_restart);
}

#[tokio::test]
async fn f1_ssr_routes_plugins_and_mods_are_rbac_gated() {
    let (_dir, state) = fixture_state("f1-ssr");
    let app = router(state.clone());
    let viewer_net = bearer_token(&state, "viewer", "network", "");
    let viewer_events = bearer_token(&state, "viewer", "server", "events");
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");

    let (status, _, plugins) = send(&app, get_with_bearer("/plugins", &viewer_net)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(plugins.contains("23-plugin catalog"));
    assert_eq!(plugins.matches("<tr><td><code>sunrise-").count(), 23);
    // Server-scoped viewer does not cover the network catalog.
    let (status, _, _) = send(&app, get_with_bearer("/plugins", &viewer_events)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, page) = send(&app, get_with_bearer("/servers/smp-main/mods", &admin_smp)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(".smod Manager"));
    assert!(page.contains("pending restart") || page.contains("in sync"));
    let (status, _, _page) = send(
        &app,
        get_with_bearer("/servers/smp-main/mods", &viewer_events),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, body) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/mods", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["mods"]["server_id"], "smp-main");
    assert_eq!(json["mods"]["pending_restart"], false);

    // Dedicated upload route is registered and enforces RBAC/audit pipeline.
    let zip = smod_zip("sunrise_demo", "0.1.0", "libsunrise_demo.so", b"ELF");
    let upload_body = json!({
        "filename": "demo.smod",
        "content_b64": b64_encode(&zip),
        "reason": "upload via route",
        "expected_revision": 1,
        "idempotency_key": "idem-route-upload",
    });
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/mods/upload",
            &upload_body,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "text={text}");
    assert!(text.contains("step_up_required"));
}

#[test]
fn f1_real_smod_archives_validate_when_present() {
    for (path, expected_id) in [
        ("../sunrise-clearlag-v0.2.0.smod", "sunrise-clearlag"),
        ("../sunrise-banitem-v0.2.0.smod", "sunrise-banitem"),
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let validated = mods::validate_smod_archive(&bytes).expect(path);
            assert_eq!(validated.mod_id, expected_id);
            assert!(validated.report.total_expanded_bytes > 0);
        }
    }
}
