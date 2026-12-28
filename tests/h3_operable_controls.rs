mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::state::AppState;
use sunrise_panel::store::step_up_fingerprint;
use sunrise_panel::wire::ActionKind;

const ELYRA: &str = "018f9f64-4e7a-7c1a-9f0d-111111111111";

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("h3", role, scope_kind, scope_id, 3600)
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

async fn post(app: &axum::Router, uri: &str, body: &Value, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, post_json_req(uri, body, bearer)).await;
    let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, json)
}

async fn get_json(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, get_req(uri, bearer)).await;
    let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, json)
}

async fn get_text(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, String) {
    let (status, _, text) = send(app, get_req(uri, bearer)).await;
    (status, text)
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

#[tokio::test]
async fn h3_console_command_rbac_scope_controls_audit_and_idempotency() {
    let (_dir, state) = fixture_state("h3-console");
    let app = router(state.clone());
    let manager = issued(&state, "moderator", "server", "smp-main");
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");

    let target = json!({"kind": "server", "server_id": "smp-main"});
    let input = json!({"kind": "console_command", "server_id": "smp-main", "command": "say hello"});
    let body = action_body(
        "console.panel",
        "command",
        "console_command",
        target.clone(),
        1,
        "h3-console-rbac-1",
        Some("operator broadcast"),
        input.clone(),
    );
    // Moderator lacks panel.console.write.
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &body,
        &manager,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");

    // Server-scoped admin cannot target another server.
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &body,
        &admin_events,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");

    // Control characters are rejected.
    for bad in [
        "say hi\r\nop attacker",
        "say hi\nop attacker",
        "say hi\0op attacker",
        "say\thi",
        "say\u{0007}hi",
    ] {
        let mut bad_body = body.clone();
        bad_body["idempotency_key"] = json!(format!("h3-console-bad-{}", bad.len()));
        bad_body["input"]["command"] = json!(bad);
        let (status, resp) = post(
            &app,
            "/api/v1/panels/console.panel/actions/command",
            &bad_body,
            &admin_smp,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bad={bad:?} resp={resp}");
    }

    // Missing reason is rejected before step-up.
    let mut no_reason = body.clone();
    no_reason["idempotency_key"] = json!("h3-console-no-reason");
    no_reason["reason"] = Value::Null;
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &no_reason,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["code"], "reason_required");

    // Valid command requires step-up, never executes a shell, and is audited before dispatch.
    let marker = std::env::temp_dir().join(format!("sunrise-h3-no-shell-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let mut valid = body.clone();
    valid["idempotency_key"] = json!("h3-console-valid-1");
    valid["input"]["command"] = json!(format!("touch {}", marker.display()));
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &valid,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "step_up_required");

    let token = issue_stepup(
        &state,
        &admin_smp,
        "console_command",
        "smp-main",
        1,
        valid["input"]["command"].as_str().unwrap(),
    );
    valid["step_up_token"] = json!(token);
    let audit_before = state.store.audit_count();
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &valid,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["dispatched"], true);
    assert_eq!(resp["result"]["shell_executed"], false);
    assert!(
        !marker.exists(),
        "console command must never execute through a shell"
    );
    assert!(state.store.audit_count() > audit_before);
    let audit = state.store.list_audit(200, None);
    assert!(
        audit
            .iter()
            .any(|e| e.action_kind == "console_command" && e.summary.contains("applied")),
        "missing console_command audit"
    );
    let logs = state.store.logs_after("smp-main", 0, 500);
    assert!(
        logs.iter()
            .any(|l| l.source == "panel" && l.message.contains("dispatched console command")),
        "missing console dispatch log"
    );

    // Duplicate Idempotency-Key returns cached outcome without a second audit entry.
    let after_first = state.store.audit_count();
    let (status, replay) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &valid,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["outcome"], "already_applied");
    assert_eq!(state.store.audit_count(), after_first);

    // Same key with a different body is an idempotency conflict.
    let mut conflict = valid.clone();
    conflict["input"]["command"] = json!("say different");
    let (status, resp) = post(
        &app,
        "/api/v1/panels/console.panel/actions/command",
        &conflict,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    assert_eq!(resp["code"], "idempotency_conflict");
}

fn issued(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    bearer_token(state, role, scope_kind, scope_id)
}

#[tokio::test]
async fn h3_backups_api_create_preview_restore_checksum_snapshot_and_lock() {
    let (_dir, state) = fixture_state("h3-backups");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let server_root = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(&server_root).unwrap();
    let props = server_root.join("server.properties");
    let original = "# original\nmotd=Original\nrcon.password=secret\n";
    std::fs::write(&props, original).unwrap();

    // GET API is RBAC + server-scope gated.
    let (status, _) = get_json(&app, "/api/v1/servers/smp-main/backups", &admin_smp).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get_json(&app, "/api/v1/servers/smp-main/backups", &admin_events).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Create backup via JSON API (no step-up required).
    let (status, created) = post(
        &app,
        "/api/v1/servers/smp-main/backups",
        &json!({
            "label": "pre-change",
            "reason": "before update",
            "expected_revision": 1,
            "idempotency_key": "h3-backup-create-1"
        }),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let backup_id = created["result"]["backup_id"].as_str().unwrap().to_string();
    let manifest = created["result"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(manifest.len(), 64);
    let (status, list) = get_json(&app, "/api/v1/servers/smp-main/backups", &admin_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["backups"].as_array().unwrap().len(), 1);
    assert_eq!(list["backups"][0]["backup_id"], backup_id);

    // Change the live file, then preview restore.
    std::fs::write(&props, "# changed\nmotd=Changed\n").unwrap();
    let (status, preview) = post(
        &app,
        "/api/v1/previews",
        &json!({"kind": "backup_restore", "server_id": "smp-main", "backup_id": backup_id}),
        &admin_smp,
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
    assert_eq!(preview["preview"]["expected_revision"], 2);

    // Restore requires step-up, then restores bytes, records a pre-change snapshot, and evidence.
    let restore = action_body(
        "backup.panel",
        "restore",
        "backup_restore",
        json!({"kind": "server", "server_id": "smp-main"}),
        2,
        "h3-backup-restore-1",
        Some("restore before failed change"),
        json!({
            "kind": "backup_restore",
            "server_id": "smp-main",
            "backup_id": backup_id,
            "confirm_sha256": manifest,
            "preview_id": preview_id,
            "preview_sha256": preview_sha,
        }),
    );
    let (status, resp) = post(
        &app,
        "/api/v1/panels/backup.panel/actions/restore",
        &restore,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    let mut restore_ok = restore.clone();
    restore_ok["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "backup_restore",
        "smp-main",
        2,
        &backup_id
    ));
    let (status, resp) = post(
        &app,
        "/api/v1/panels/backup.panel/actions/restore",
        &restore_ok,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(std::fs::read_to_string(&props).unwrap(), original);
    let pre_snapshot = resp["result"]["pre_change_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pre_path = state
        .server_data_root()
        .join("backups")
        .join("smp-main")
        .join(&pre_snapshot)
        .join("files")
        .join("server.properties");
    assert_eq!(
        std::fs::read_to_string(&pre_path).unwrap(),
        "# changed\nmotd=Changed\n"
    );
    let ev_id = resp["result"]["evidence"]["id"].as_str().unwrap();
    assert!(state.store.verify_evidence(ev_id).is_ok());

    // Corrupting the backup archive is caught at preview (checksum verification).
    let (status, created2) = post(
        &app,
        "/api/v1/servers/smp-main/backups",
        &json!({
            "label": "tamper-target",
            "expected_revision": 3,
            "idempotency_key": "h3-backup-create-2"
        }),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created2}");
    let backup2 = created2["result"]["backup_id"]
        .as_str()
        .unwrap()
        .to_string();
    let archive_file = state
        .server_data_root()
        .join("backups")
        .join("smp-main")
        .join(&backup2)
        .join("files")
        .join("server.properties");
    std::fs::write(&archive_file, "corrupted").unwrap();
    let (status, resp) = post(
        &app,
        "/api/v1/previews",
        &json!({"kind": "backup_restore", "server_id": "smp-main", "backup_id": backup2}),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");

    // Per-server backup mutex rejects overlapping backup operations.
    state
        .backup_locks
        .lock()
        .unwrap()
        .insert("smp-main".to_string());
    let (status, resp) = post(
        &app,
        "/api/v1/panels/backup.panel/actions/create",
        &action_body(
            "backup.panel",
            "create",
            "backup_create",
            json!({"kind": "server", "server_id": "smp-main"}),
            4,
            "h3-backup-locked",
            None,
            json!({"kind": "backup_create", "server_id": "smp-main", "label": "locked"}),
        ),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    state.backup_locks.lock().unwrap().remove("smp-main");
}

#[tokio::test]
async fn h3_resource_pack_json_form_and_app_js_helper_contract() {
    let (_dir, state) = fixture_state("h3-resourcepacks");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");

    let (_, js) = get_text(&app, "/static/app.js", &admin_smp).await;
    for needle in [
        "sunriseAction",
        "X-CSRF-Token",
        "Idempotency-Key",
        "crypto.randomUUID",
        "data-action",
        "data-action-form",
        "/api/v1/step-up",
        "textContent",
    ] {
        assert!(js.contains(needle), "app.js missing {needle}");
    }
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("onclick="));

    let (status, page) = get_text(&app, "/servers/smp-main/resource-packs", &admin_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("data-action-form"));
    assert!(page.contains("data-kind=\"resource_pack_external_url_set\""));
    assert!(page.contains("name=\"url\""));
    assert!(page.contains("Upload resource pack"));
    assert!(page.contains("Set external URL"));
    assert!(!page.contains("onclick="));
    assert!(!page.contains(
        "<form method=\"post\" action=\"/api/v1/servers/smp-main/resource-packs/external-url\""
    ));
    // Upload/Install/Enable/Disable/Remove/Rollback controls exist on managers.
    for (path, needles) in [
        (
            "/servers/smp-main/mods",
            vec![
                "Upload &amp; Install",
                "Install from catalog",
                "data-kind=\"mod_upload_install\"",
            ],
        ),
        (
            "/servers/smp-main/datapacks",
            vec![
                "Upload &amp; Install",
                "Reload Datapacks",
                "data-kind=\"datapack_install\"",
            ],
        ),
        (
            "/servers/smp-main/resource-packs",
            vec!["Upload resource pack", "data-kind=\"resource_pack_upload\""],
        ),
    ] {
        let (status, body) = get_text(&app, path, &admin_smp).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for needle in needles {
            assert!(body.contains(needle), "{path} missing {needle}");
        }
    }

    // JSON external URL submission works (previously urlencoded form 400'd).
    let (_, props) = get_json(
        &app,
        "/api/v1/servers/smp-main/config/properties",
        &admin_smp,
    )
    .await;
    let base_sha = props["view"]["base_sha256"].as_str().unwrap().to_string();
    let body = json!({
        "url": "https://github.com/Sunrise/pack.zip",
        "sha1": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "Join the pack",
        "require_resource_pack": false,
        "base_sha256": base_sha,
        "reason": "set external pack",
        "expected_revision": 1,
        "idempotency_key": "h3-rp-external-json",
        "step_up_token": issue_stepup(
            &state,
            &admin_smp,
            "resource_pack_external_url_set",
            "smp-main",
            1,
            "https://github.com/Sunrise/pack.zip"
        ),
    });
    let (status, resp) = post(
        &app,
        "/api/v1/servers/smp-main/resource-packs/external-url",
        &body,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let props_text = std::fs::read_to_string(
        state
            .server_data_root()
            .join("smp-main")
            .join("server.properties"),
    )
    .unwrap();
    assert!(props_text.contains("resource-pack=https://github.com/Sunrise/pack.zip"));

    // Urlencoded submissions are still rejected rather than silently accepted.
    let mut urlencoded = Request::builder()
        .method("POST")
        .uri("/api/v1/servers/smp-main/resource-packs/external-url")
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, format!("Bearer {admin_smp}"))
        .body(Body::from(
            "url=https%3A%2F%2Fgithub.com%2FSunrise%2Fpack.zip",
        ))
        .unwrap();
    urlencoded
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    let (status, _, _) = send(&app, urlencoded).await;
    assert!(!status.is_success());
}

#[tokio::test]
async fn h3_server_scoped_files_and_lossless_properties_edit() {
    let (_dir, state) = fixture_state("h3-files-props");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");

    // Server-scoped file write action creates only under the target server root.
    let write = action_body(
        "files.panel",
        "write",
        "file_write",
        json!({"kind": "file", "server_id": "smp-main", "path": "h3.toml"}),
        1,
        "h3-file-write-1",
        Some("create scoped file"),
        json!({"kind": "file_write", "path": "h3.toml", "content_b64": "bW90ZCA9ICJoaSIK"}),
    );
    // Need config dir exists in server root for atomic write.
    std::fs::create_dir_all(state.server_data_root().join("smp-main").join("config")).unwrap();
    let mut with_step = write.clone();
    with_step["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "file_write",
        "smp-main",
        1,
        "h3.toml"
    ));
    let (status, resp) = post(
        &app,
        "/api/v1/panels/files.panel/actions/write",
        &with_step,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        std::fs::read_to_string(state.server_data_root().join("smp-main").join("h3.toml")).unwrap(),
        "motd = \"hi\"\n"
    );
    // Server-scoped admin cannot write to another server.
    let mut cross = write.clone();
    cross["idempotency_key"] = json!("h3-file-cross");
    cross["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_events,
        "file_write",
        "smp-main",
        1,
        "h3.toml"
    ));
    let (status, _) = post(
        &app,
        "/api/v1/panels/files.panel/actions/write",
        &cross,
        &admin_events,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Traversal rejected by FileJail.
    let traversal = action_body(
        "files.panel",
        "write",
        "file_write",
        json!({"kind": "file", "server_id": "smp-main", "path": "../escape.toml"}),
        1,
        "h3-file-traversal",
        Some("bad path"),
        json!({"kind": "file_write", "path": "../escape.toml", "content_b64": "eA=="}),
    );
    let (status, resp) = post(
        &app,
        "/api/v1/panels/files.panel/actions/write",
        &traversal,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert!(!state.server_data_root().join("escape.toml").exists());

    // Pages/API are server-scoped and expose save/create controls.
    let (status, smp_page) = get_text(&app, "/servers/smp-main/files", &admin_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(smp_page.contains("h3.toml"));
    assert!(smp_page.contains("Save / create file"));
    assert!(smp_page.contains("data-action-form"));
    assert!(smp_page.contains("data-kind=\"file_write\""));
    assert!(!smp_page.contains("onclick="));
    let (status, events_page) = get_text(&app, "/servers/events/files", &admin_events).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!events_page.contains("h3.toml"));
    let (status, listing) =
        get_json(&app, "/api/v1/servers/smp-main/files?path=.", &admin_smp).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    assert!(listing.to_string().contains("h3.toml"));
    let (status, listing) =
        get_json(&app, "/api/v1/servers/events/files?path=.", &admin_events).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!listing.to_string().contains("h3.toml"));

    // Lossless server.properties edit via config page/API.
    let server_dir = state.server_data_root().join("smp-main");
    std::fs::create_dir_all(&server_dir).unwrap();
    let props_path = server_dir.join("server.properties");
    let original = concat!(
        "# keep comment\r\n",
        "motd=Hello Sunrise\r\n",
        "rcon.password=supersecret\r\n",
        "unknown.key=keep-me\r\n",
        "resource-pack=\r\n",
        "resource-pack-sha1=\r\n",
        "require-resource-pack=false\r\n",
        "# trailing"
    );
    std::fs::write(&props_path, original).unwrap();
    let (status, view) = get_json(
        &app,
        "/api/v1/servers/smp-main/config/properties",
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let base_sha = view["view"]["base_sha256"].as_str().unwrap().to_string();
    assert!(
        view["view"]["content_redacted"]
            .as_str()
            .unwrap()
            .contains("rcon.password=[REDACTED]")
    );
    assert!(!view.to_string().contains("supersecret"));
    let (status, page) = get_text(&app, "/servers/smp-main/config", &admin_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("server.properties (lossless)"));
    assert!(page.contains("server_properties_apply"));
    assert!(page.contains("name=\"updates\""));
    assert!(!page.contains("onclick="));

    let apply_req = action_body(
        "config.panel",
        "properties",
        "server_properties_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "h3-props-apply-1",
        Some("update MOTD losslessly"),
        json!({
            "kind": "server_properties_apply",
            "server_id": "smp-main",
            "updates": {"motd": "New MOTD"},
            "base_sha256": base_sha,
        }),
    );
    let (status, resp) = post(
        &app,
        "/api/v1/panels/config.panel/actions/properties",
        &apply_req,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    let mut apply_ok = apply_req.clone();
    apply_ok["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "server_properties_apply",
        "smp-main",
        1,
        "server.properties"
    ));
    let (status, resp) = post(
        &app,
        "/api/v1/panels/config.panel/actions/properties",
        &apply_ok,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let after = std::fs::read_to_string(&props_path).unwrap();
    assert!(after.starts_with("# keep comment\r\n"));
    assert!(after.contains("motd=New MOTD\r\n"));
    assert!(after.contains("rcon.password=supersecret\r\n"));
    assert!(after.contains("unknown.key=keep-me\r\n"));
    assert!(after.ends_with("# trailing"));
    assert!(after.contains("\r\n"));
    let audit = state.store.list_audit(200, None);
    assert!(
        audit
            .iter()
            .any(|e| e.action_kind == "server_properties_apply")
    );
    assert!(!audit.iter().any(|e| e.payload.contains("supersecret")));
    // Replaying the same idempotency key does not write or audit again.
    let audit_count = state.store.audit_count();
    let (status, replay) = post(
        &app,
        "/api/v1/panels/config.panel/actions/properties",
        &apply_ok,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["outcome"], "already_applied");
    assert_eq!(state.store.audit_count(), audit_count);
}

#[tokio::test]
async fn h3_pages_have_clickable_controls_and_zero_inline_onclick() {
    let (_dir, state) = fixture_state("h3-controls");
    let app = router(state.clone());
    let owner = bearer_token(&state, "owner", "network", "");
    let viewer = bearer_token(&state, "viewer", "server", "smp-main");
    let moderator = bearer_token(&state, "moderator", "network", "");

    let (status, overview) = get_text(&app, "/servers/smp-main", &owner).await;
    assert_eq!(status, StatusCode::OK);
    for label in ["Start", "Stop", "Restart", "Kill"] {
        assert!(
            overview.contains(&format!(">{label}</button>")),
            "missing lifecycle {label}"
        );
    }
    assert!(overview.contains("data-action="));
    assert!(!overview.contains("onclick="));
    // Viewer does not see lifecycle mutation buttons.
    let (status, viewer_overview) = get_text(&app, "/servers/smp-main", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!viewer_overview.contains("data-kind=\"server_lifecycle\""));
    assert!(viewer_overview.contains("panel.lifecycle.execute"));

    let (_, console) = get_text(&app, "/servers/smp-main/console", &owner).await;
    assert!(console.contains("Console Command"));
    assert!(console.contains("data-kind=\"console_command\""));
    assert!(console.contains("name=\"command\""));
    assert!(console.contains("data-kind=\"server_lifecycle\""));
    assert!(!console.contains("onclick="));

    let (_, backups) = get_text(&app, "/servers/smp-main/backups", &owner).await;
    assert!(backups.contains("Create Backup"));
    assert!(backups.contains("data-kind=\"backup_create\""));

    // Reports and anti-cheat expose real clickable workflow controls.
    let (_, report) = get_text(&app, "/reports/rpt-0001", &moderator).await;
    for needle in [
        ">Claim</button>",
        ">Escalate</button>",
        ">Close</button>",
        ">Comment</button>",
        "data-kind=\"report_claim\"",
        "data-kind=\"report_comment\"",
        "data-kind=\"report_close\"",
        "Punish",
        "data-kind=\"moderation_kick\"",
    ] {
        assert!(report.contains(needle), "report missing {needle}");
    }
    assert!(!report.contains("onclick="));

    let (_, anticheat) = get_text(&app, "/anticheat", &moderator).await;
    for needle in [
        ">Confirm</button>",
        ">Dismiss</button>",
        ">Escalate</button>",
        "data-kind=\"anticheat_decision\"",
    ] {
        assert!(anticheat.contains(needle), "anticheat missing {needle}");
    }
    assert!(!anticheat.contains("onclick="));

    // Owner has unmask permission -> Player 360 shows Unmask IP.
    let (_, player) = get_text(&app, &format!("/servers/smp-main/players/{ELYRA}"), &owner).await;
    assert!(player.contains(">Unmask IP</button>"));
    assert!(player.contains("data-kind=\"player_ip_unmask\""));
    assert!(!player.contains("onclick="));
    // Moderator without panel.ip.unmask does not see unmask.
    let (_, player_mod) = get_text(
        &app,
        &format!("/servers/smp-main/players/{ELYRA}"),
        &moderator,
    )
    .await;
    assert!(!player_mod.contains("Unmask IP"));

    // New action kind is part of the closed RBAC policy as destructive+step-up.
    let policy = sunrise_panel::rbac::base_action_policy(ActionKind::ServerPropertiesApply);
    assert_eq!(
        policy.permission,
        sunrise_panel::rbac::Permission::PanelConfigEdit
    );
    assert!(policy.requires_reason && policy.requires_step_up);
}

#[tokio::test]
async fn h3_step_up_ticket_is_bound_to_concrete_resource() {
    let (_dir, state) = fixture_state("h3-stepup-resource");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    std::fs::create_dir_all(state.server_data_root().join("smp-main")).unwrap();

    let action = action_body(
        "files.panel",
        "write",
        "file_write",
        json!({"kind": "file", "server_id": "smp-main", "path": "a.toml"}),
        1,
        "h3-stepup-resource-a",
        Some("write concrete file"),
        json!({"kind": "file_write", "path": "a.toml", "content_b64": "bW90ZCA9ICJhIgo="}),
    );

    // Ticket issued for resource "b.toml" must be rejected when applied to "a.toml".
    let (status, issued) = post(
        &app,
        "/api/v1/step-up",
        &json!({
            "token": admin_smp,
            "reason": "authorize file write",
            "action": "file_write",
            "server_id": "smp-main",
            "resource": "b.toml",
            "revision": 1
        }),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let mut wrong = action.clone();
    wrong["step_up_token"] = issued["step_up_token"].clone();
    let (status, resp) = post(
        &app,
        "/api/v1/panels/files.panel/actions/write",
        &wrong,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "step_up_required");
    assert!(!state.server_data_root().join("smp-main/a.toml").exists());

    // Ticket issued for resource "a.toml" at the same revision succeeds.
    let (status, issued) = post(
        &app,
        "/api/v1/step-up",
        &json!({
            "token": admin_smp,
            "reason": "authorize file write",
            "action": "file_write",
            "server_id": "smp-main",
            "resource": "a.toml",
            "revision": 1
        }),
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let mut ok = action;
    ok["step_up_token"] = issued["step_up_token"].clone();
    let (status, resp) = post(
        &app,
        "/api/v1/panels/files.panel/actions/write",
        &ok,
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert!(state.server_data_root().join("smp-main/a.toml").exists());
}
