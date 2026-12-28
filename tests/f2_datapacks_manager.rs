mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::archive::ArchiveLimits;
use sunrise_panel::datapacks;
use sunrise_panel::rbac::{self, Permission, Role};
use sunrise_panel::state::AppState;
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

fn deflated_entry<'a>(name: &'a str, data: &'a [u8]) -> ZipEntrySpec<'a> {
    ZipEntrySpec {
        name,
        data,
        method: 8,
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

fn mcmeta(description: &str) -> String {
    json!({
        "pack": {
            "pack_format": 61,
            "description": description
        }
    })
    .to_string()
}

fn datapack_zip(description: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let meta = mcmeta(description);
    let mut entries = vec![file_entry("pack.mcmeta", meta.as_bytes())];
    entries.extend(extra.iter().map(|(name, data)| file_entry(name, data)));
    build_zip(&entries)
}

fn datapack_zip_with_meta(meta: &[u8], extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut entries = vec![file_entry("pack.mcmeta", meta)];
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
        "panel_id": "datapacks.panel",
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
            "/api/v1/panels/datapacks.panel/actions/action",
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

fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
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

fn world_dir(state: &AppState, server_id: &str, world_id: &str) -> std::path::PathBuf {
    state
        .server_data_root()
        .join("worlds")
        .join(server_id)
        .join(world_id)
}

fn install_input(server_id: &str, world_id: &str, filename: &str, zip: &[u8]) -> Value {
    json!({
        "kind": "datapack_install",
        "server_id": server_id,
        "world_id": world_id,
        "filename": filename,
        "content_b64": b64_encode(zip),
    })
}

#[test]
fn f2_policy_rbac_closed_actions_and_canonicalization() {
    assert_eq!(
        Permission::PanelDatapacksRead.as_str(),
        "panel.datapacks.read"
    );
    assert_eq!(
        Permission::PanelDatapacksManage.as_str(),
        "panel.datapacks.manage"
    );
    assert!(Role::Admin.has(Permission::PanelDatapacksRead));
    assert!(Role::Admin.has(Permission::PanelDatapacksManage));
    assert!(Role::Owner.has(Permission::PanelDatapacksRead));
    assert!(Role::Owner.has(Permission::PanelDatapacksManage));
    assert!(!Role::Viewer.has(Permission::PanelDatapacksRead));
    assert!(!Role::Moderator.has(Permission::PanelDatapacksManage));
    assert!(!Permission::PanelDatapacksRead.requires_explicit_target_scope());
    assert!(Permission::PanelDatapacksManage.requires_explicit_target_scope());
    assert_eq!(
        Permission::parse("panel.datapacks.read"),
        Some(Permission::PanelDatapacksRead)
    );

    let kinds = [
        ActionKind::DatapackInstall,
        ActionKind::DatapackEnable,
        ActionKind::DatapackDisable,
        ActionKind::DatapackReorder,
        ActionKind::DatapackRemove,
        ActionKind::DatapackRollback,
        ActionKind::DatapackReload,
    ];
    for kind in kinds {
        assert_eq!(
            rbac::action_permission(kind),
            Some(Permission::PanelDatapacksManage)
        );
        let policy = rbac::base_action_policy(kind);
        assert_eq!(policy.danger, DangerLevel::Destructive);
        assert!(policy.requires_reason);
        assert!(policy.requires_step_up);
    }

    assert_eq!(
        datapacks::canonical_world_id("  World_Nether ").unwrap(),
        "world_nether"
    );
    for bad in [
        "",
        ".",
        "..",
        "../x",
        "a/b",
        "a\\b",
        "a\0b",
        "evil..name",
        ".hidden",
    ] {
        assert!(
            datapacks::canonical_world_id(bad).is_err(),
            "world id should reject {bad:?}"
        );
    }
    for bad in ["../x", "a/b", "a\\b", "a\0b", "..", ""] {
        assert!(
            datapacks::canonical_pack_id(bad).is_err(),
            "pack id should reject {bad:?}"
        );
    }
    assert_eq!(
        datapacks::canonical_pack_id_from_filename("My_Pack.ZIP").unwrap(),
        ("my_pack".to_string(), "my_pack.zip".to_string())
    );
    assert!(datapacks::canonical_pack_id_from_filename("../evil.zip").is_err());
    assert!(datapacks::canonical_pack_id_from_filename("evil.txt").is_err());

    assert_eq!(datapacks::MAX_COMPRESSED_BYTES, 64 * 1024 * 1024);
    assert_eq!(datapacks::MAX_ENTRIES, 10_000);
    assert_eq!(datapacks::MAX_ENTRY_BYTES, 16 * 1024 * 1024);
    assert_eq!(datapacks::MAX_EXPANDED_BYTES, 256 * 1024 * 1024);
    assert_eq!(datapacks::MAX_RATIO, 100);
    assert_eq!(datapacks::MAX_PATH_BYTES, 512);
    assert_eq!(datapacks::MAX_MCMETA_BYTES, 64 * 1024);
}

#[test]
fn f2_zip_slip_zip_bomb_and_strict_mcmeta_rejected() {
    // zip-slip / unsafe entries
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "traversal",
            datapack_zip("x", &[("../../etc/passwd", b"pwn")]),
        ),
        (
            "backslash",
            datapack_zip("x", &[("..\\..\\evil.txt", b"pwn")]),
        ),
        ("drive", datapack_zip("x", &[("C:\\evil.txt", b"pwn")])),
        ("absolute", datapack_zip("x", &[("/etc/passwd", b"pwn")])),
        (
            "symlink",
            build_zip(&[
                file_entry("pack.mcmeta", mcmeta("x").as_bytes()),
                ZipEntrySpec {
                    name: "link.txt",
                    data: b"/etc/passwd",
                    method: 0,
                    external_attrs: 0o120777 << 16,
                    flags: 0,
                },
            ]),
        ),
    ];
    for (name, zip) in &cases {
        let err = datapacks::validate_datapack_archive("evil.zip", zip).unwrap_err();
        assert!(
            matches!(
                err.code,
                sunrise_panel::wire::ErrorCode::InvalidInput
                    | sunrise_panel::wire::ErrorCode::CapExceeded
            ),
            "{name}: {err:?}"
        );
    }

    // ratio > 100:1
    let zeros = vec![0u8; 1024 * 1024];
    let ratio_zip = build_zip(&[
        file_entry("pack.mcmeta", mcmeta("x").as_bytes()),
        deflated_entry("data/demo/functions/bomb.mcfunction", &zeros),
    ]);
    let err = datapacks::validate_datapack_archive("bomb.zip", &ratio_zip).unwrap_err();
    assert!(
        err.message.contains("ratio") || err.message.contains("compression"),
        "{err:?}"
    );

    // per-entry cap > 16 MiB declared
    let huge = vec![0u8; (16 * 1024 * 1024) + 1];
    let per_entry_zip = build_zip(&[
        file_entry("pack.mcmeta", mcmeta("x").as_bytes()),
        deflated_entry("data/demo/functions/huge.mcfunction", &huge),
    ]);
    let err = datapacks::validate_datapack_archive("huge.zip", &per_entry_zip).unwrap_err();
    assert!(
        err.message.contains("per-entry") || err.message.contains("cap"),
        "{err:?}"
    );

    // > max entries (10001 total including pack.mcmeta)
    let names: Vec<String> = (0..10_000)
        .map(|i| format!("data/demo/functions/f{i}.mcfunction"))
        .collect();
    let mut many: Vec<ZipEntrySpec> = Vec::with_capacity(10_001);
    let meta = mcmeta("many");
    many.push(file_entry("pack.mcmeta", meta.as_bytes()));
    for name in &names {
        many.push(file_entry(name.as_str(), b"say hi\n"));
    }
    let many_zip = build_zip(&many);
    let err = datapacks::validate_datapack_archive("many.zip", &many_zip).unwrap_err();
    assert!(err.message.contains("entries"), "{err:?}");

    // total uncompressed cap via explicit datapack limits
    let small = ArchiveLimits {
        max_expanded_bytes: 64,
        max_entries: 10_000,
        ..datapacks::datapack_limits()
    };
    let total_zip = datapack_zip(
        "total",
        &[
            ("data/demo/functions/a.mcfunction", &[b'a'; 40]),
            ("data/demo/functions/b.mcfunction", &[b'b'; 40]),
        ],
    );
    let err = datapacks::validate_datapack_archive_with_limits("total.zip", &total_zip, small)
        .unwrap_err();
    assert!(
        err.message.contains("expanded") || err.message.contains("cap"),
        "{err:?}"
    );

    // truncated ZIP
    let valid = datapack_zip("ok", &[]);
    let truncated = valid[..valid.len() / 2].to_vec();
    assert!(datapacks::validate_datapack_archive("trunc.zip", &truncated).is_err());

    // pack.mcmeta > 64 KiB
    let mut big_meta = mcmeta("big");
    let target_len: usize = 64 * 1024 + 16;
    big_meta.push_str(&" ".repeat(target_len.saturating_sub(big_meta.len())));
    let big_zip = datapack_zip_with_meta(big_meta.as_bytes(), &[]);
    assert!(datapacks::validate_datapack_archive("big.zip", &big_zip).is_err());

    // deeply nested JSON description
    let nested = format!("{}x{}", "[".repeat(40), "]".repeat(40));
    let deep = format!(
        "{}{nested}",
        "{\"pack\":{\"pack_format\":61,\"description\":"
    ) + "}}";
    let deep_zip = datapack_zip_with_meta(deep.as_bytes(), &[]);
    let err = datapacks::validate_datapack_archive("deep.zip", &deep_zip).unwrap_err();
    assert!(err.message.contains("depth"), "{err:?}");

    // duplicate pack_format keys
    let dup_zip = datapack_zip_with_meta(br#"{"pack":{"pack_format":61,"pack_format":61}}"#, &[]);
    let err = datapacks::validate_datapack_archive("dup.zip", &dup_zip).unwrap_err();
    assert!(err.message.contains("duplicate"), "{err:?}");

    // trailing data
    let trailing_zip = datapack_zip_with_meta(br#"{"pack":{"pack_format":61}} trailing"#, &[]);
    let err = datapacks::validate_datapack_archive("trail.zip", &trailing_zip).unwrap_err();
    assert!(err.message.contains("trailing"), "{err:?}");

    // invalid UTF-8 and raw NUL
    let utf8_zip = datapack_zip_with_meta(
        &[
            b'{', b'"', b'p', b'a', b'c', b'k', b'"', b':', b'{', b'}', b'}', 0xff,
        ],
        &[],
    );
    let err = datapacks::validate_datapack_archive("utf8.zip", &utf8_zip).unwrap_err();
    assert!(err.message.contains("UTF-8"), "{err:?}");
    let nul_zip = datapack_zip_with_meta(
        &[
            b'{', b'"', b'p', b'a', b'c', b'k', b'"', b':', b'{', 0, b'}', b'}',
        ],
        &[],
    );
    let err = datapacks::validate_datapack_archive("nul.zip", &nul_zip).unwrap_err();
    assert!(err.message.contains("NUL"), "{err:?}");
    let escaped_nul_zip = datapack_zip_with_meta(
        br#"{"pack":{"pack_format":61,"description":"a\u0000b"}}"#,
        &[],
    );
    assert!(datapacks::validate_datapack_archive("esc-nul.zip", &escaped_nul_zip).is_err());

    // invalid pack_format shapes/ranges
    for raw in [
        br#"{"pack":{"pack_format":"61"}}"#.as_slice(),
        br#"{"pack":{"pack_format":61.5}}"#.as_slice(),
        br#"{"pack":{"pack_format":0}}"#.as_slice(),
        br#"{"pack":{"pack_format":999}}"#.as_slice(),
        br#"{"license":"x"}"#.as_slice(),
    ] {
        let zip = build_zip(&[file_entry("pack.mcmeta", raw)]);
        assert!(
            datapacks::validate_datapack_archive("badfmt.zip", &zip).is_err(),
            "raw={}",
            String::from_utf8_lossy(raw)
        );
    }

    // strict plain-text description: only text/extra, clickEvent ignored
    let chat_zip = datapack_zip_with_meta(
        br#"{"pack":{"pack_format":61,"description":{"text":"PlainName","clickEvent":{"action":"open_url","value":"https://evil.example"},"extra":[{"text":" Plus"}]}}}"#,
        &[],
    );
    let validated = datapacks::validate_datapack_archive("chat.zip", &chat_zip).unwrap();
    assert_eq!(validated.description, "PlainName Plus");
    assert!(!validated.description.contains("clickEvent"));
    assert!(!validated.description.contains("evil.example"));
}

#[tokio::test]
async fn f2_ssr_api_rbac_and_negative_actions_zero_write() {
    let (_dir, state) = fixture_state("f2-rbac");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_net = bearer_token(&state, "admin", "network", "");
    let owner_net = bearer_token(&state, "owner", "network", "");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");
    let moderator_smp = bearer_token(&state, "moderator", "server", "smp-main");

    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "page={page}");
    assert!(page.contains("Datapacks Manager"));
    assert!(page.contains("World selector"));
    assert!(page.contains("Load order"));
    assert!(page.contains("Conflicts &amp; worldgen warnings"));
    assert!(page.contains("restart"));

    let (status, _, _) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks", &admin_net),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks", &moderator_smp),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks", &owner_net),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "page={page}");

    let (status, _, body) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/datapacks?world=world", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["datapacks"]["server_id"], "smp-main");
    assert_eq!(view["datapacks"]["world_id"], "world");
    assert_eq!(view["datapacks"]["pending_restart"], false);
    let (status, _, _) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/datapacks", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // POST routes are registered through method_guard (not 405).
    let valid_zip = datapack_zip("route", &[]);
    let upload_body = json!({
        "world_id": "world",
        "filename": "route.zip",
        "content_b64": b64_encode(&valid_zip),
        "reason": "upload via route",
        "expected_revision": 1,
        "idempotency_key": "idem-route-upload",
    });
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/datapacks/upload",
            &upload_body,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "text={text}");
    assert!(text.contains("step_up_required"), "text={text}");

    let reload_body = json!({
        "world_id": "world",
        "reason": "",
        "expected_revision": 1,
        "idempotency_key": "idem-route-reload",
    });
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/datapacks/reload",
            &reload_body,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "text={text}");
    assert!(text.contains("reason_required"), "text={text}");

    // Negative zips via action: rejected with zero filesystem writes.
    let before = tree_snapshot(&state.server_data_root());
    let bad_zips = [
        datapack_zip("x", &[("../../etc/passwd", b"pwn")]),
        datapack_zip("x", &[("..\\evil.txt", b"pwn")]),
        datapack_zip("x", &[("C:\\evil.txt", b"pwn")]),
        build_zip(&[
            file_entry("pack.mcmeta", mcmeta("x").as_bytes()),
            ZipEntrySpec {
                name: "link.txt",
                data: b"/etc/passwd",
                method: 0,
                external_attrs: 0o120777 << 16,
                flags: 0,
            },
        ]),
    ];
    for (i, zip) in bad_zips.iter().enumerate() {
        let body = action_body(
            "datapack_install",
            "smp-main",
            install_input("smp-main", "world", "evil.zip", zip),
            1,
            &format!("idem-badzip-{i}"),
            Some("bad zip"),
        );
        let (status, out) = post_action(&app, &body, &admin_smp).await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::CONFLICT,
            "i={i} status={status} out={out}"
        );
    }
    assert_eq!(tree_snapshot(&state.server_data_root()), before);

    // Symlinked <world>/datapacks is refused with zero writes to the link target.
    let world = world_dir(&state, "smp-main", "world");
    std::fs::create_dir_all(&world).unwrap();
    let outside = state.server_data_root().join("outside-target");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, world.join("datapacks")).unwrap();
    let outside_before = tree_snapshot(&outside);
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "ok.zip", &valid_zip),
        1,
        "idem-symlink-world",
        Some("symlinked datapacks"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_smp, body, 1).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(
        out["message"].as_str().unwrap_or("").contains("symlink"),
        "out={out}"
    );
    assert_eq!(tree_snapshot(&outside), outside_before);
    assert!(!state.server_data_root().join("datapacks").exists());
}

#[tokio::test]
async fn f2_install_enable_disable_reorder_conflicts_worldgen_level_dat_untouched() {
    let (_dir, state) = fixture_state("f2-lifecycle");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let world = world_dir(&state, "smp-main", "world");
    std::fs::create_dir_all(&world).unwrap();
    let level_path = world.join("level.dat");
    let level_bytes = b"LEVEL-DAT-SENTINEL-DO-NOT-TOUCH\x00\x01\x02";
    std::fs::write(&level_path, level_bytes).unwrap();

    let alpha_zip = datapack_zip(
        "<script>alert('x')</script>",
        &[
            ("data/demo/recipes/shared.json", b"{\"recipe\":1}"),
            ("data/demo/worldgen/biome/river.json", b"{\"biome\":1}"),
        ],
    );
    let beta_zip = datapack_zip(
        "Beta plain",
        &[
            ("data/demo/recipes/shared.json", b"{\"recipe\":2}"),
            ("data/demo/structure/village.nbt", b"structure-bytes"),
        ],
    );

    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-install-alpha",
        Some("install alpha"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 1).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 2);
    assert_eq!(out["result"]["pending_restart"], true);
    assert_eq!(out["result"]["order"], json!(["alpha"]));

    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "beta.zip", &beta_zip),
        2,
        "idem-install-beta",
        Some("install beta"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 2).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 3);

    let datapacks_dir = world.join("datapacks");
    assert!(datapacks_dir.join("alpha.zip").is_file());
    assert!(datapacks_dir.join("beta.zip").is_file());
    let manifest_raw = std::fs::read_to_string(datapacks_dir.join("datapack_order.json")).unwrap();
    let manifest: Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest["order"], json!(["alpha", "beta"]));
    assert_eq!(manifest["files"], json!(["alpha.zip", "beta.zip"]));
    assert_eq!(manifest["pending_restart"], true);

    // Conflict & worldgen warnings name affected packs and concrete paths.
    let view = state.datapacks_view("smp-main", "world").unwrap();
    let conflict = view
        .warnings
        .iter()
        .find(|w| w.kind == "conflict")
        .expect("conflict warning");
    assert_eq!(
        conflict.paths,
        vec!["data/demo/recipes/shared.json".to_string()]
    );
    assert!(conflict.pack_ids.contains(&"alpha".to_string()));
    assert!(conflict.pack_ids.contains(&"beta".to_string()));
    assert!(conflict.message.contains("alpha"));
    assert!(conflict.message.contains("beta"));
    let alpha_worldgen = view
        .warnings
        .iter()
        .find(|w| {
            w.kind == "worldgen"
                && w.pack_ids.contains(&"alpha".to_string())
                && w.paths
                    .contains(&"data/demo/worldgen/biome/river.json".to_string())
        })
        .expect("alpha worldgen warning");
    assert!(alpha_worldgen.message.contains("worldgen"));
    assert!(view.warnings.iter().any(|w| {
        w.kind == "worldgen"
            && w.pack_ids.contains(&"beta".to_string())
            && w.paths
                .contains(&"data/demo/structure/village.nbt".to_string())
    }));

    // SSR shows escaped description, warnings, load order and pending restart badge.
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks?world=world", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("alpha.zip"));
    assert!(page.contains("beta.zip"));
    assert!(page.contains("pending restart"));
    assert!(page.contains("data/demo/recipes/shared.json"));
    assert!(page.contains("data/demo/worldgen/biome/river.json"));
    assert!(page.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    assert!(!page.contains("<script>alert"));

    // Disable beta: renames .zip -> .zip.disabled and removes the conflict.
    let body = action_body(
        "datapack_disable",
        "smp-main",
        json!({"kind":"datapack_disable","server_id":"smp-main","world_id":"world","pack_id":"beta"}),
        3,
        "idem-disable-beta",
        Some("disable beta"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 3).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 4);
    assert!(datapacks_dir.join("beta.zip.disabled").is_file());
    assert!(!datapacks_dir.join("beta.zip").exists());
    let view = state.datapacks_view("smp-main", "world").unwrap();
    assert!(!view.warnings.iter().any(|w| w.kind == "conflict"));
    assert_eq!(view.order, vec!["alpha".to_string()]);

    // Re-enable beta then reorder.
    let body = action_body(
        "datapack_enable",
        "smp-main",
        json!({"kind":"datapack_enable","server_id":"smp-main","world_id":"world","pack_id":"beta"}),
        4,
        "idem-enable-beta",
        Some("enable beta"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 4).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert!(datapacks_dir.join("beta.zip").is_file());

    let body = action_body(
        "datapack_reorder",
        "smp-main",
        json!({"kind":"datapack_reorder","server_id":"smp-main","world_id":"world","order":["beta","alpha"]}),
        5,
        "idem-reorder",
        Some("beta first"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 5).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["result"]["order"], json!(["beta", "alpha"]));
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(datapacks_dir.join("datapack_order.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["order"], json!(["beta", "alpha"]));
    assert_eq!(manifest["files"], json!(["beta.zip", "alpha.zip"]));

    // Invalid reorder (missing enabled pack) is rejected.
    let body = action_body(
        "datapack_reorder",
        "smp-main",
        json!({"kind":"datapack_reorder","server_id":"smp-main","world_id":"world","order":["beta"]}),
        6,
        "idem-reorder-bad",
        Some("bad reorder"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 6).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");

    // live level.dat is never modified.
    assert_eq!(std::fs::read(&level_path).unwrap(), level_bytes);
}

#[tokio::test]
async fn f2_reload_requires_runtime_support_and_step_up() {
    let (_dir, state) = fixture_state("f2-reload");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let zip = datapack_zip(
        "reload demo",
        &[("data/demo/functions/a.mcfunction", b"say a")],
    );

    // Fixture smp-main is running; hot reload is unsupported by default.
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &zip),
        1,
        "idem-install-reload",
        Some("install alpha"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 1).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["result"]["pending_restart"], true);
    let view = state.datapacks_view("smp-main", "world").unwrap();
    assert!(view.pending_restart);
    assert_eq!(view.apply_mode, "restart");
    assert!(!view.hot_reload_supported);

    // Reload rejected when runtime hot-reload is unsupported.
    let body = action_body(
        "datapack_reload",
        "smp-main",
        json!({"kind":"datapack_reload","server_id":"smp-main","world_id":"world"}),
        2,
        "idem-reload-unsupported",
        Some("reload world"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body.clone(), 2).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(
        out["message"]
            .as_str()
            .unwrap_or("")
            .contains("requires_restart"),
        "out={out}"
    );
    let view = state.datapacks_view("smp-main", "world").unwrap();
    assert!(view.pending_restart);
    assert_eq!(view.revision, 2);

    // Missing reason -> 400 reason_required.
    let no_reason = action_body(
        "datapack_reload",
        "smp-main",
        json!({"kind":"datapack_reload","server_id":"smp-main","world_id":"world"}),
        2,
        "idem-reload-noreason",
        None,
    );
    let (status, out) = post_action(&app, &no_reason, &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(out["code"], "reason_required");

    // Runtime confirms hot reload support.
    state.set_datapack_runtime("smp-main", true, true);
    let view = state.datapacks_view("smp-main", "world").unwrap();
    assert!(view.hot_reload_supported);
    assert_eq!(view.apply_mode, "restart");

    // Missing step-up -> 403 step_up_required.
    let body = action_body(
        "datapack_reload",
        "smp-main",
        json!({"kind":"datapack_reload","server_id":"smp-main","world_id":"world"}),
        2,
        "idem-reload-nostep",
        Some("reload world"),
    );
    let (status, out) = post_action(&app, &body, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");
    assert_eq!(out["code"], "step_up_required");

    // Expired step-up -> 403.
    let mut expired_body = body.clone();
    let token = issue_step_up(&state, &admin, &expired_body, 2);
    assert!(state.store.expire_step_up_ticket(&token));
    expired_body["step_up_token"] = json!(token);
    let (status, out) = post_action(&app, &expired_body, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");
    assert_eq!(out["code"], "step_up_required");

    // Valid reload clears pending_restart and sets applied_revision.
    let body = action_body(
        "datapack_reload",
        "smp-main",
        json!({"kind":"datapack_reload","server_id":"smp-main","world_id":"world"}),
        2,
        "idem-reload-ok",
        Some("reload world"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 2).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 3);
    assert_eq!(out["result"]["reloaded"], true);
    assert_eq!(out["result"]["pending_restart"], false);
    let view = state.datapacks_view("smp-main", "world").unwrap();
    assert!(!view.pending_restart);
    assert_eq!(view.applied_revision, 3);
    assert_eq!(view.apply_mode, "reload");

    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(
            world_dir(&state, "smp-main", "world").join("datapacks/datapack_order.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["pending_restart"], false);
    assert_eq!(manifest["applied_revision"], 3);

    // Stopped + supported runtime: install does not queue pending_restart.
    state.set_datapack_runtime("smp-main", false, true);
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "beta.zip", &zip),
        3,
        "idem-install-stopped",
        Some("install while stopped"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 3).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["result"]["pending_restart"], false);
}

#[tokio::test]
async fn f2_audit_failure_cas_rbac_and_snapshot_rollback_tamper() {
    let (_dir, state) = fixture_state("f2-rollback");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let admin_net = bearer_token(&state, "admin", "network", "");
    let world = world_dir(&state, "smp-main", "world");
    std::fs::create_dir_all(&world).unwrap();
    let level_path = world.join("level.dat");
    let level_bytes = b"live-level-sentinel";
    std::fs::write(&level_path, level_bytes).unwrap();

    let alpha_zip = datapack_zip("alpha", &[("data/demo/functions/a.mcfunction", b"say a")]);
    let beta_zip = datapack_zip("beta", &[("data/demo/functions/b.mcfunction", b"say b")]);

    // Missing reason -> 400 reason_required.
    let no_reason = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-noreason",
        None,
    );
    let (status, out) = post_action(&app, &no_reason, &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "out={out}");
    assert_eq!(out["code"], "reason_required");

    // Missing step-up -> 403.
    let no_step = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-nostep",
        Some("install alpha"),
    );
    let (status, out) = post_action(&app, &no_step, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");
    assert_eq!(out["code"], "step_up_required");

    // Admin with only network scope is denied exact-server manage permission.
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-adminnet",
        Some("install alpha"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin_net, body, 1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "out={out}");

    // Audit sink failure -> 503 with zero filesystem writes.
    let before = tree_snapshot(&state.server_data_root());
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-audit-fail",
        Some("install alpha"),
    );
    let token = issue_step_up(&state, &admin, &body, 1);
    let mut body = body;
    body["step_up_token"] = json!(token);
    state.store.set_fail_audits(true);
    let (status, out) = post_action(&app, &body, &admin).await;
    state.store.set_fail_audits(false);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "out={out}");
    assert_eq!(out["code"], "audit_unavailable");
    assert_eq!(tree_snapshot(&state.server_data_root()), before);
    assert!(!state.server_data_root().join("datapacks").exists());

    // Install alpha rev1 -> 2.
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "alpha.zip", &alpha_zip),
        1,
        "idem-alpha",
        Some("install alpha"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 1).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 2);

    // Install beta rev2 -> 3 (snapshot captures alpha-only state).
    let body = action_body(
        "datapack_install",
        "smp-main",
        install_input("smp-main", "world", "beta.zip", &beta_zip),
        2,
        "idem-beta",
        Some("install beta"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 2).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 3);
    let pre_beta_snapshot = out["result"]["snapshot_id"].as_str().unwrap().to_string();

    // Stale revision -> 409 stale_revision with current_revision.
    let stale = action_body(
        "datapack_disable",
        "smp-main",
        json!({"kind":"datapack_disable","server_id":"smp-main","world_id":"world","pack_id":"alpha"}),
        2,
        "idem-stale",
        Some("stale disable"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, stale, 2).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert_eq!(out["code"], "stale_revision");
    assert_eq!(out["current_revision"], 3);

    // Disable alpha rev3 -> 4.
    let body = action_body(
        "datapack_disable",
        "smp-main",
        json!({"kind":"datapack_disable","server_id":"smp-main","world_id":"world","pack_id":"alpha"}),
        3,
        "idem-disable-alpha",
        Some("disable alpha"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 3).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 4);
    let datapacks_dir = world.join("datapacks");
    assert!(datapacks_dir.join("alpha.zip.disabled").is_file());
    assert!(datapacks_dir.join("beta.zip").is_file());

    // Rollback to pre-beta snapshot rev4 -> 5 restores alpha-only exact bytes.
    let body = action_body(
        "datapack_rollback",
        "smp-main",
        json!({"kind":"datapack_rollback","server_id":"smp-main","world_id":"world","snapshot_id": pre_beta_snapshot}),
        4,
        "idem-rollback",
        Some("rollback to alpha-only"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 4).await;
    assert_eq!(status, StatusCode::OK, "out={out}");
    assert_eq!(out["new_revision"], 5);
    assert_eq!(out["result"]["restored_snapshot_id"], pre_beta_snapshot);
    assert_eq!(out["result"]["order"], json!(["alpha"]));
    assert!(datapacks_dir.join("alpha.zip").is_file());
    assert!(!datapacks_dir.join("alpha.zip.disabled").exists());
    assert!(!datapacks_dir.join("beta.zip").exists());
    assert!(!datapacks_dir.join("beta.zip.disabled").exists());
    assert_eq!(
        std::fs::read(datapacks_dir.join("alpha.zip")).unwrap(),
        alpha_zip
    );
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(datapacks_dir.join("datapack_order.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["order"], json!(["alpha"]));
    assert_eq!(manifest["revision"], 5);

    // SSR lists the snapshot and no conflict/worldgen warnings remain.
    let (status, _, page) = send(
        &app,
        get_with_bearer("/servers/smp-main/datapacks?world=world", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Pre-change snapshots"));
    assert!(page.contains(&pre_beta_snapshot));

    // Tamper snapshot bytes -> rollback rejected with SHA-256 verification error.
    let snapshot_file = state
        .server_data_root()
        .join("datapacks/smp-main/world/snapshots")
        .join(&pre_beta_snapshot)
        .join("files/alpha.zip");
    assert!(snapshot_file.is_file());
    let tampered = b"TAMPERED-BYTES".to_vec();
    std::fs::write(&snapshot_file, &tampered).unwrap();
    let state_before_tamper = tree_snapshot(&world);
    let body = action_body(
        "datapack_rollback",
        "smp-main",
        json!({"kind":"datapack_rollback","server_id":"smp-main","world_id":"world","snapshot_id": pre_beta_snapshot}),
        5,
        "idem-rollback-tamper",
        Some("rollback tampered"),
    );
    let (status, out) = post_action_with_step(&state, &app, &admin, body, 5).await;
    assert_eq!(status, StatusCode::CONFLICT, "out={out}");
    assert!(
        out["message"].as_str().unwrap_or("").contains("SHA-256"),
        "out={out}"
    );
    assert_eq!(tree_snapshot(&world), state_before_tamper);
    assert_eq!(
        state.datapacks_view("smp-main", "world").unwrap().revision,
        5
    );

    // Audit failure on a later mutation leaves the world tree unchanged.
    let before = tree_snapshot(&world);
    let body = action_body(
        "datapack_remove",
        "smp-main",
        json!({"kind":"datapack_remove","server_id":"smp-main","world_id":"world","pack_id":"alpha"}),
        5,
        "idem-remove-auditfail",
        Some("remove alpha"),
    );
    let token = issue_step_up(&state, &admin, &body, 5);
    let mut body = body;
    body["step_up_token"] = json!(token);
    state.store.set_fail_audits(true);
    let (status, out) = post_action(&app, &body, &admin).await;
    state.store.set_fail_audits(false);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "out={out}");
    assert_eq!(out["code"], "audit_unavailable");
    assert_eq!(tree_snapshot(&world), before);

    // level.dat is untouched throughout.
    assert_eq!(std::fs::read(&level_path).unwrap(), level_bytes);
}
