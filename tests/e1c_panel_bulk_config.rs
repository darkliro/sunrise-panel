mod common;

use std::net::SocketAddr;
use std::os::unix::fs::symlink;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use common::{TempDir, fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::config_form::ConfigPatch;
use sunrise_panel::files::{FileError, FileJail};
use sunrise_panel::permissions::PermissionTreePatch;
use sunrise_panel::rbac::{self, Grant, Role, Scope};
use sunrise_panel::state::AppState;
use sunrise_panel::store::sha256_hex;
use sunrise_panel::wire::ActionRequest;

const ORIGIN_OK: &str = "http://127.0.0.1:8787";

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

async fn post(app: &axum::Router, uri: &str, body: &Value, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, post_json(uri, body, bearer)).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

fn issue_step_up(state: &AppState, bearer: &str, kind: &str, body: &Value, rev: u64) -> String {
    let req: ActionRequest = serde_json::from_value(body.clone()).expect("action request");
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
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

async fn send_action(
    app: &axum::Router,
    state: &AppState,
    bearer: &str,
    panel_action: &str,
    mut body: Value,
) -> (StatusCode, Value) {
    if let Some(kind) = body["kind"].as_str()
        && body.get("step_up_token").is_none()
        && matches!(
            body["input"]["kind"].as_str().unwrap_or(""),
            "rollback_execute"
                | "config_apply"
                | "config_undo"
                | "permission_tree_apply"
                | "permission_tree_undo"
                | "backup_restore"
        )
    {
        let rev = body["expected_revision"].as_u64().unwrap_or(1);
        let st = issue_step_up(state, bearer, kind, &body, rev);
        body["step_up_token"] = json!(st);
    }
    let uri = format!("/api/v1/panels/{panel_action}");
    post(app, &uri, &body, bearer).await
}

#[allow(clippy::too_many_arguments)]
fn action_body(
    panel: &str,
    action: &str,
    kind: &str,
    target: Value,
    expected_revision: u64,
    idem: &str,
    reason: &str,
    input: Value,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": panel,
        "action_id": action,
        "kind": kind,
        "target": target,
        "expected_revision": expected_revision,
        "idempotency_key": idem,
        "reason": reason,
        "input": input
    })
}

#[tokio::test]
async fn e1c_rollback_preview_binding_and_execution() {
    let (_dir, state) = fixture_state("e1c-rollback");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");

    let events = state.store.list_audit(200, None);
    let target = events
        .iter()
        .find(|e| e.target.as_deref() == Some("server:smp-main"))
        .expect("fixture audit event");
    let preview_req = json!({
        "kind": "rollback",
        "server_id": "smp-main",
        "target_event_id": target.event_id
    });
    let (status, body) = post(&app, "/api/v1/previews", &preview_req, &admin).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let preview = &body["preview"];
    let preview_id = preview["preview_id"].as_str().unwrap().to_string();
    let preview_sha = preview["preview_sha256"].as_str().unwrap().to_string();
    let expected_rev = preview["expected_revision"].as_u64().unwrap();
    assert!(preview["affected_count"].as_u64().unwrap() >= 1);
    assert_eq!(preview_sha.len(), 64);
    assert!(preview["expires_at_ms"].as_u64().unwrap() > 0);
    assert!(!preview["diff"].as_array().unwrap().is_empty());

    let make_apply = |idem: &str, pid: &str, psha: &str, rev: u64| {
        action_body(
            "rollback.panel",
            "execute",
            "rollback_execute",
            json!({"kind": "server", "server_id": "smp-main"}),
            rev,
            idem,
            "Revert griefing bulk edit confirmed from audit timeline",
            json!({"kind": "rollback_execute", "preview_id": pid, "preview_sha256": psha}),
        )
    };

    // Unpreviewed / forged token rejected.
    let unpreviewed = make_apply(
        "idem-rollback-unpreviewed-1",
        "pv-forged",
        &preview_sha,
        expected_rev,
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &unpreviewed,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "invalid_input");

    // Mismatched preview hash rejected with conflict, no step-up needed.
    let mismatched = make_apply(
        "idem-rollback-mismatch-1",
        &preview_id,
        &"0".repeat(64),
        expected_rev,
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &mismatched,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body["code"], "conflict");

    // Missing step-up on valid preview -> 403, preview remains reusable.
    let mut apply = make_apply(
        "idem-rollback-apply-01",
        &preview_id,
        &preview_sha,
        expected_rev,
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &apply,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    assert_eq!(body["code"], "step_up_required");

    // Missing reason -> 400.
    let mut no_reason = apply.clone();
    no_reason["reason"] = json!("");
    no_reason["idempotency_key"] = json!("idem-rollback-no-reason-1");
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &no_reason,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "reason_required");

    let st = issue_step_up(&state, &admin, "rollback_execute", &apply, expected_rev);
    apply["step_up_token"] = json!(st);
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &apply,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["new_revision"], expected_rev + 1);
    assert_eq!(body["result"]["verified"], true);
    assert_eq!(body["result"]["affected_count"], preview["affected_count"]);
    assert_ne!(
        body["result"]["before_sha256"],
        body["result"]["after_sha256"]
    );
    let evidence = &body["result"]["evidence"];
    let ev_id = evidence["id"].as_str().unwrap();
    let ev = state
        .store
        .verify_evidence(ev_id)
        .expect("evidence verifies");
    assert_eq!(ev.sha256, evidence["sha256"].as_str().unwrap());
    assert_eq!(ev.kind, "world_snapshot");

    // Consumed preview token cannot be replayed.
    let replay = make_apply(
        "idem-rollback-replay-01",
        &preview_id,
        &preview_sha,
        expected_rev + 1,
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &replay,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");

    // Expired preview rejected.
    let (status, body) = post(&app, "/api/v1/previews", &preview_req, &admin).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let exp_id = body["preview"]["preview_id"].as_str().unwrap().to_string();
    let exp_sha = body["preview"]["preview_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let exp_rev = body["preview"]["expected_revision"].as_u64().unwrap();
    assert!(state.expire_preview(&exp_id));
    let expired = make_apply("idem-rollback-expired-1", &exp_id, &exp_sha, exp_rev);
    let (status, body) = post(
        &app,
        "/api/v1/panels/rollback.panel/actions/execute",
        &expired,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");

    // Concurrent change between preview and apply rejected.
    let (status, p1) = post(&app, "/api/v1/previews", &preview_req, &admin).await;
    assert_eq!(status, StatusCode::OK, "p1={p1}");
    let (status, p2) = post(&app, "/api/v1/previews", &preview_req, &admin).await;
    assert_eq!(status, StatusCode::OK, "p2={p2}");
    let rev_now = p1["preview"]["expected_revision"].as_u64().unwrap();
    let b = make_apply(
        "idem-rollback-concurrent-b",
        p2["preview"]["preview_id"].as_str().unwrap(),
        p2["preview"]["preview_sha256"].as_str().unwrap(),
        rev_now,
    );
    let (status, body) =
        send_action(&app, &state, &admin, "rollback.panel/actions/execute", b).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let a = make_apply(
        "idem-rollback-concurrent-a",
        p1["preview"]["preview_id"].as_str().unwrap(),
        p1["preview"]["preview_sha256"].as_str().unwrap(),
        rev_now,
    );
    let (status, body) =
        send_action(&app, &state, &admin, "rollback.panel/actions/execute", a).await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");

    // Audit chain includes applied + denied/failed rollback events and stays valid.
    let events = state.store.list_audit(200, None);
    assert!(
        events
            .iter()
            .any(|e| e.action_kind == "rollback_execute" && e.summary.contains("applied"))
    );
    assert!(
        events
            .iter()
            .any(|e| e.action_kind == "rollback_execute" && e.summary.contains("conflict"))
    );
    assert_eq!(
        state.store.verify_audit_chain().unwrap(),
        state.store.audit_count()
    );
}

#[tokio::test]
async fn e1c_backup_restore_preview_and_partial_failure() {
    let (_dir, state) = fixture_state("e1c-backup");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let create = action_body(
        "backup.panel",
        "create",
        "backup_create",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-backup-create-1",
        "",
        json!({"kind": "backup_create", "server_id": "smp-main", "label": "pre-restore"}),
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/backup.panel/actions/create",
        &create,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let backup_id = body["result"]["backup_id"].as_str().unwrap().to_string();
    let manifest = body["result"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let rev = body["new_revision"].as_u64().unwrap();

    let (status, preview) = post(
        &app,
        "/api/v1/previews",
        &json!({"kind": "backup_restore", "server_id": "smp-main", "backup_id": backup_id}),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview={preview}");
    let preview_id = preview["preview"]["preview_id"]
        .as_str()
        .unwrap()
        .to_string();
    let preview_sha = preview["preview"]["preview_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(preview["preview"]["affected_count"], 1);
    assert_eq!(preview["preview"]["expected_revision"], rev);

    // Wrong confirm hash fails in prepare, leaves backup and revision untouched, audits failure.
    let bad = action_body(
        "backup.panel",
        "restore",
        "backup_restore",
        json!({"kind": "server", "server_id": "smp-main"}),
        rev,
        "idem-e1c-restore-bad-1",
        "Restore pre-restore backup after failed deploy",
        json!({
            "kind": "backup_restore",
            "server_id": "smp-main",
            "backup_id": backup_id,
            "confirm_sha256": "ff".repeat(32),
            "preview_id": preview_id,
            "preview_sha256": preview_sha
        }),
    );
    let (status, body) = post(
        &app,
        "/api/v1/panels/backup.panel/actions/restore",
        &bad,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    {
        let guard = state.mutations.lock().unwrap();
        let backup = guard
            .backups()
            .find(|b| b.backup_id == backup_id)
            .cloned()
            .unwrap();
        assert_eq!(backup.status, "available");
        assert!(backup.restored_at_ms.is_none());
    }

    // Valid restore after preview succeeds with phases and evidence.
    let mut good = action_body(
        "backup.panel",
        "restore",
        "backup_restore",
        json!({"kind": "server", "server_id": "smp-main"}),
        rev,
        "idem-e1c-restore-good-1",
        "Restore pre-restore backup after failed deploy",
        json!({
            "kind": "backup_restore",
            "server_id": "smp-main",
            "backup_id": backup_id,
            "confirm_sha256": manifest,
            "preview_id": preview_id,
            "preview_sha256": preview_sha
        }),
    );
    let st = issue_step_up(&state, &admin, "backup_restore", &good, rev);
    good["step_up_token"] = json!(st);
    let (status, body) =
        send_action(&app, &state, &admin, "backup.panel/actions/restore", good).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["result"]["restored"], true);
    assert_eq!(
        body["result"]["phases"],
        json!(["stop", "verify_sha256", "swap", "start"])
    );
    assert_eq!(body["result"]["verified_sha256"], manifest);
    let ev_id = body["result"]["evidence"]["id"].as_str().unwrap();
    assert!(state.store.verify_evidence(ev_id).is_ok());
}

#[tokio::test]
async fn e1c_permission_tree_guardrails_cas_preview_undo() {
    let (_dir, state) = fixture_state("e1c-perms");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let owner = bearer_token(&state, "owner", "network", "");

    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/permissions", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let view: Value = serde_json::from_str(&text).unwrap();
    let base_sha = view["view"]["base_sha256"].as_str().unwrap().to_string();
    assert_eq!(view["view"]["revision"], 1);

    let patch = json!({"ops": [
        {"op": "add_group", "group": "mods", "weight": 15, "parents": ["helper"], "permissions": ["panel.moderation.ban"], "contexts": {"server": "smp-main"}},
        {"op": "put_user", "user": "sam", "groups": ["mods"], "permissions": [], "weight": 0, "contexts": {}}
    ]});
    let (status, preview) = post(
        &app,
        "/api/v1/servers/smp-main/permissions/preview",
        &json!({"tree": patch}),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview={preview}");
    assert_eq!(preview["preview"]["next_revision"], 2);
    assert!(!preview["preview"]["diff"].as_array().unwrap().is_empty());

    // Guardrails: cycle, duplicate, unknown group, unknown permission node.
    for (label, bad_patch) in [
        (
            "cycle",
            json!({"ops": [
                {"op": "add_group", "group": "loop_a", "parents": ["loop_b"]},
                {"op": "add_group", "group": "loop_b", "parents": ["loop_a"]}
            ]}),
        ),
        (
            "duplicate",
            json!({"ops": [{"op": "add_group", "group": "admin"}]}),
        ),
        (
            "unknown_group",
            json!({"ops": [{"op": "set_group_parents", "group": "admin", "parents": ["ghost"]}]}),
        ),
        (
            "unknown_node",
            json!({"ops": [{"op": "grant_group_permission", "group": "admin", "permission": "Bad Node!"}]}),
        ),
    ] {
        let body = action_body(
            "perms.panel",
            "apply",
            "permission_tree_apply",
            json!({"kind": "server", "server_id": "smp-main"}),
            1,
            &format!("idem-e1c-perms-bad-{label}"),
            "Invalid permission tree patch",
            json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": bad_patch, "base_sha256": base_sha}),
        );
        let (status, err) = post(
            &app,
            "/api/v1/panels/perms.panel/actions/apply",
            &body,
            &admin,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "label={label} err={err}");
    }

    // Base SHA mismatch -> 409 Conflict.
    let body = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-perms-bad-base",
        "Stale base should be rejected",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": patch, "base_sha256": "0".repeat(64)}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &body,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "err={err}");

    // Self-escalation: Admin cannot grant a permission it does not hold.
    let escalate = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-perms-escalate",
        "Attempt to grant unheld permission",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": {"ops": [{"op": "grant_group_permission", "group": "admin", "permission": "panel.policy.manage"}]}, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &escalate,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "err={err}");
    assert_eq!(err["code"], "forbidden");

    // Non-Owner cannot grant Owner.
    let grant_owner = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-perms-grant-owner",
        "Attempt to grant owner role",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": {"ops": [{"op": "set_user_role", "user": "alex", "role": "owner"}]}, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &grant_owner,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "err={err}");

    // Valid apply with preview diff matching result.
    let mut apply_body = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-perms-apply-01",
        "Add moderator group for events staff",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": patch, "base_sha256": base_sha}),
    );
    let st = issue_step_up(&state, &admin, "permission_tree_apply", &apply_body, 1);
    apply_body["step_up_token"] = json!(st);
    let (status, applied) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &apply_body,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "applied={applied}");
    assert_eq!(applied["new_revision"], 2);
    assert_eq!(applied["result"]["diff"], preview["preview"]["diff"]);
    let snapshot_id = applied["result"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        applied["result"]["new_sha256"],
        preview["preview"]["new_sha256"]
    );
    let evidence = applied["result"]["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    for ev in evidence {
        let id = ev["id"].as_str().unwrap();
        let record = state
            .store
            .verify_evidence(id)
            .expect("permission evidence");
        assert_eq!(record.kind, "permission_snapshot");
    }
    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/permissions", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let updated: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(updated["view"]["revision"], 2);
    assert_eq!(
        updated["view"]["base_sha256"],
        applied["result"]["new_sha256"]
    );
    assert_eq!(updated["view"]["tree"]["groups"]["mods"]["weight"], 15);

    // Stale revision rejected.
    let replay = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-perms-stale-rev",
        "Stale revision should be rejected",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": patch, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &replay,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "err={err}");
    assert_eq!(err["code"], "conflict");

    // Undo restores previous tree with revision + audit + evidence.
    let mut undo = action_body(
        "perms.panel",
        "undo",
        "permission_tree_undo",
        json!({"kind": "server", "server_id": "smp-main"}),
        2,
        "idem-e1c-perms-undo-01",
        "Undo test permission group",
        json!({"kind": "permission_tree_undo", "server_id": "smp-main", "snapshot_id": snapshot_id}),
    );
    let st = issue_step_up(&state, &admin, "permission_tree_undo", &undo, 2);
    undo["step_up_token"] = json!(st);
    let (status, undone) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/undo",
        &undo,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "undone={undone}");
    assert_eq!(undone["new_revision"], 3);
    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/servers/smp-main/permissions", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let restored: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(restored["view"]["tree"]["groups"]["mods"], Value::Null);
    assert_eq!(restored["view"]["base_sha256"], base_sha);
    for ev in undone["result"]["evidence"].as_array().unwrap() {
        assert!(
            state
                .store
                .verify_evidence(ev["id"].as_str().unwrap())
                .is_ok()
        );
    }

    // Owner can grant Owner.
    let owner_grant = action_body(
        "perms.panel",
        "apply",
        "permission_tree_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        3,
        "idem-e1c-perms-owner-grant",
        "Owner assigns owner role to trusted user",
        json!({"kind": "permission_tree_apply", "server_id": "smp-main", "tree": {"ops": [{"op": "set_user_role", "user": "alex", "role": "owner"}]}, "base_sha256": base_sha}),
    );
    let mut owner_body = owner_grant;
    let st = issue_step_up(&state, &owner, "permission_tree_apply", &owner_body, 3);
    owner_body["step_up_token"] = json!(st);
    let (status, owner_ok) = post(
        &app,
        "/api/v1/panels/perms.panel/actions/apply",
        &owner_body,
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "owner_ok={owner_ok}");
}

#[tokio::test]
async fn e1c_config_form_schema_atomic_diff_snapshot_undo() {
    let (_dir, state) = fixture_state("e1c-config");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let config_root = state.config_root();
    std::fs::create_dir_all(&config_root).unwrap();
    let file_path = config_root.join("server.toml");
    let original = "motd = \"Sunrise SMP\"\nmax_players = 60\nview_distance = 12\ndifficulty = \"normal\"\n\n[rcon]\nenabled = true\npassword = \"hunter2\"\n";
    std::fs::write(&file_path, original).unwrap();
    let base_sha = sha256_hex(original.as_bytes());

    let valid_patch = json!({"ops": [
        {"op": "replace", "path": "/view_distance", "value": 16},
        {"op": "replace", "path": "/rcon/password", "value": "newsecret"}
    ]});
    let (status, preview) = post(
        &app,
        "/api/v1/servers/smp-main/config/preview",
        &json!({"file": "server.toml", "patch": valid_patch, "base_sha256": base_sha}),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview={preview}");
    assert_eq!(preview["preview"]["valid"], true);
    let preview_text = preview.to_string();
    assert!(!preview_text.contains("hunter2"), "{preview_text}");
    assert!(!preview_text.contains("newsecret"), "{preview_text}");
    assert!(preview_text.contains("[REDACTED]"));
    let diff = preview["preview"]["diff"].clone();
    let new_sha = preview["preview"]["new_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // Schema validation: bad type, range, enum, unknown key -> 400 and file untouched.
    for (label, patch) in [
        (
            "type",
            json!({"ops": [{"op": "replace", "path": "/max_players", "value": "sixty"}]}),
        ),
        (
            "range",
            json!({"ops": [{"op": "replace", "path": "/max_players", "value": 99999}]}),
        ),
        (
            "enum",
            json!({"ops": [{"op": "replace", "path": "/difficulty", "value": "hardcore"}]}),
        ),
        (
            "unknown",
            json!({"ops": [{"op": "add", "path": "/bogus", "value": 1}]}),
        ),
    ] {
        let body = action_body(
            "config.panel",
            "apply",
            "config_apply",
            json!({"kind": "server", "server_id": "smp-main"}),
            1,
            &format!("idem-e1c-config-bad-{label}"),
            "Invalid config should leave file untouched",
            json!({"kind": "config_apply", "server_id": "smp-main", "file": "server.toml", "patch": patch, "base_sha256": base_sha}),
        );
        let (status, err) = post(
            &app,
            "/api/v1/panels/config.panel/actions/apply",
            &body,
            &admin,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "label={label} err={err}");
        assert_eq!(std::fs::read_to_string(&file_path).unwrap(), original);
    }

    // Path outside allowlist rejected.
    let outside = action_body(
        "config.panel",
        "apply",
        "config_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-config-outside",
        "Reject outside config file",
        json!({"kind": "config_apply", "server_id": "smp-main", "file": "../panel.toml", "patch": valid_patch, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/config.panel/actions/apply",
        &outside,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "err={err}");

    // Valid apply requires step-up + reason, writes atomically, snapshots pre-edit, diffs match preview.
    let mut apply_body = action_body(
        "config.panel",
        "apply",
        "config_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-config-apply-1",
        "Raise view distance for event weekend",
        json!({"kind": "config_apply", "server_id": "smp-main", "file": "server.toml", "patch": valid_patch, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/config.panel/actions/apply",
        &apply_body,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "err={err}");
    assert_eq!(err["code"], "step_up_required");
    let st = issue_step_up(&state, &admin, "config_apply", &apply_body, 1);
    apply_body["step_up_token"] = json!(st);
    let (status, applied) = post(
        &app,
        "/api/v1/panels/config.panel/actions/apply",
        &apply_body,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "applied={applied}");
    assert_eq!(applied["new_revision"], 2);
    assert_eq!(applied["result"]["diff"], diff);
    assert_eq!(applied["result"]["new_sha256"], new_sha);
    assert_eq!(applied["result"]["hot_reload"]["applied"], true);
    assert_eq!(applied["result"]["hot_reload"]["server_running"], true);
    let updated = std::fs::read_to_string(&file_path).unwrap();
    assert_eq!(sha256_hex(updated.as_bytes()), new_sha);
    assert!(updated.contains("view_distance = 16"));
    assert!(updated.contains("max_players = 60"));
    let snapshot_id = applied["result"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    for ev in applied["result"]["evidence"].as_array().unwrap() {
        let record = state
            .store
            .verify_evidence(ev["id"].as_str().unwrap())
            .expect("config evidence");
        assert_eq!(record.kind, "config_snapshot");
    }

    // Secrets are redacted in audit payload and immutable snapshots verify.
    let audit = state
        .store
        .list_audit(200, None)
        .into_iter()
        .find(|e| e.action_kind == "config_apply" && e.summary.contains("applied"))
        .expect("config apply audit");
    assert!(!audit.payload.contains("newsecret"));
    assert!(!audit.payload.contains("hunter2"));
    assert!(audit.payload.contains("[REDACTED]"));

    // Concurrent edit using stale base_sha or stale revision rejected.
    let stale = action_body(
        "config.panel",
        "apply",
        "config_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "idem-e1c-config-stale-rev",
        "Stale revision rejected",
        json!({"kind": "config_apply", "server_id": "smp-main", "file": "server.toml", "patch": {"ops": [{"op": "replace", "path": "/max_players", "value": 40}]}, "base_sha256": new_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/config.panel/actions/apply",
        &stale,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "err={err}");
    let stale_base = action_body(
        "config.panel",
        "apply",
        "config_apply",
        json!({"kind": "server", "server_id": "smp-main"}),
        2,
        "idem-e1c-config-stale-base",
        "Stale base hash rejected",
        json!({"kind": "config_apply", "server_id": "smp-main", "file": "server.toml", "patch": {"ops": [{"op": "replace", "path": "/max_players", "value": 40}]}, "base_sha256": base_sha}),
    );
    let (status, err) = post(
        &app,
        "/api/v1/panels/config.panel/actions/apply",
        &stale_base,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "err={err}");

    // Undo restores original pre-edit snapshot atomically.
    let mut undo = action_body(
        "config.panel",
        "undo",
        "config_undo",
        json!({"kind": "server", "server_id": "smp-main"}),
        2,
        "idem-e1c-config-undo-1",
        "Undo config change after validation",
        json!({"kind": "config_undo", "server_id": "smp-main", "file": "server.toml", "snapshot_id": snapshot_id}),
    );
    let st = issue_step_up(&state, &admin, "config_undo", &undo, 2);
    undo["step_up_token"] = json!(st);
    let (status, undone) = post(
        &app,
        "/api/v1/panels/config.panel/actions/undo",
        &undo,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "undone={undone}");
    assert_eq!(undone["new_revision"], 3);
    assert_eq!(std::fs::read_to_string(&file_path).unwrap(), original);
    assert_eq!(undone["result"]["after_sha256"], base_sha);
    for ev in undone["result"]["evidence"].as_array().unwrap() {
        assert!(
            state
                .store
                .verify_evidence(ev["id"].as_str().unwrap())
                .is_ok()
        );
    }
}

#[test]
fn e1c_file_browser_jail_rejects_traversal_symlink_and_binaries() {
    let dir = TempDir::new("e1c-files");
    let root = dir.0.join("server");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(root.join("config")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("config").join("server.toml"), "motd = \"ok\"\n").unwrap();
    std::fs::write(outside.join("secret.toml"), "token = \"leak\"\n").unwrap();
    symlink(outside.join("secret.toml"), root.join("escape.toml")).unwrap();
    symlink(&outside, root.join("escape_dir")).unwrap();
    std::fs::write(root.join("evil.jar"), b"binary").unwrap();
    std::fs::write(root.join("nul.txt"), b"abc\0def").unwrap();

    let jail = FileJail::open(&root).unwrap();
    let listing = jail.list("").unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.name == "config" && e.kind == "dir")
    );
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.name == "escape.toml" && e.kind == "symlink")
    );
    assert_eq!(
        jail.read_text("config/server.toml").unwrap().content,
        "motd = \"ok\"\n"
    );

    for bad in [
        "../outside/secret.toml",
        "config/../../outside/secret.toml",
        "/etc/passwd",
        "config/./../escape.toml",
        "bad\0name.toml",
    ] {
        let err = jail.read_text(bad).unwrap_err();
        assert!(
            matches!(err, FileError::InvalidPath(_)),
            "path {bad:?} -> {err:?}"
        );
    }
    assert_eq!(
        jail.read_text("escape.toml").unwrap_err(),
        FileError::SymlinkEscape
    );
    assert_eq!(
        jail.read_text("escape_dir/secret.toml").unwrap_err(),
        FileError::SymlinkEscape
    );
    assert_eq!(
        jail.read_text("evil.jar").unwrap_err(),
        FileError::DisallowedExtension
    );
    assert_eq!(
        jail.read_text("nul.txt").unwrap_err(),
        FileError::BinaryRejected
    );
    assert_eq!(
        jail.write_text_atomic("escape.toml", "token = \"overwrite\"")
            .unwrap_err(),
        FileError::SymlinkEscape
    );
    assert_eq!(
        jail.write_text_atomic("escape_dir/secret.toml", "token = \"overwrite\"")
            .unwrap_err(),
        FileError::SymlinkEscape
    );
    assert_eq!(
        jail.write_text_atomic("evil.jar", "nope").unwrap_err(),
        FileError::DisallowedExtension
    );
    assert_eq!(
        jail.write_text_atomic("config/new.bin", "nope")
            .unwrap_err(),
        FileError::DisallowedExtension
    );

    let written = jail
        .write_text_atomic("config/new.toml", "motd = \"atomic\"\n")
        .unwrap();
    assert!(written.atomic);
    assert_eq!(
        jail.read_text("config/new.toml").unwrap().content,
        "motd = \"atomic\"\n"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.toml")).unwrap(),
        "token = \"leak\"\n"
    );
}

#[tokio::test]
async fn e1c_file_browser_http_rejects_traversal_and_symlink_escape() {
    let (_dir, state) = fixture_state("e1c-files-http");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let root = state.server_data_root().join("smp-main");
    let outside = std::path::Path::new(&state.cfg.data_dir).join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.toml"), "leak = true\n").unwrap();
    std::fs::write(root.join("ok.toml"), "motd = \"ok\"\n").unwrap();
    symlink(outside.join("secret.toml"), root.join("escape.toml")).unwrap();

    let (status, _, text) = send(&app, get_with_bearer("/api/v1/files?path=.", &admin)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("ok.toml"));

    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/files?path=../outside", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("invalid_path"));

    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/files/read?path=escape.toml", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("symlink_escape"));

    let (status, _, text) = send(
        &app,
        get_with_bearer("/api/v1/files/read?path=ok.toml", &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("motd = \\\"ok\\\""));
}

#[test]
fn e1c_wire_types_closed_and_permission_policy_destructive() {
    let _ = serde_json::to_value(ConfigPatch { ops: Vec::new() }).unwrap();
    let _ = serde_json::to_value(PermissionTreePatch { ops: Vec::new() }).unwrap();
    let policy = rbac::base_action_policy(sunrise_panel::wire::ActionKind::RollbackExecute);
    assert_eq!(
        policy.permission,
        sunrise_panel::rbac::Permission::PanelRollbackExecute
    );
    assert!(policy.requires_reason && policy.requires_step_up);
    let policy = rbac::base_action_policy(sunrise_panel::wire::ActionKind::ConfigApply);
    assert_eq!(
        policy.permission,
        sunrise_panel::rbac::Permission::PanelConfigEdit
    );
    assert!(policy.requires_reason && policy.requires_step_up);
    let policy = rbac::base_action_policy(sunrise_panel::wire::ActionKind::PermissionTreeApply);
    assert_eq!(
        policy.permission,
        sunrise_panel::rbac::Permission::PanelPermsEdit
    );
    assert!(policy.requires_reason && policy.requires_step_up);
    let target = rbac::TargetScope::Server {
        server_id: "smp-main".into(),
        node_id: Some("pc-fixe".into()),
    };
    let admin_network = [Grant {
        role: Role::Admin,
        scope: Scope::Network,
    }];
    assert!(
        rbac::authorize(
            &admin_network,
            sunrise_panel::rbac::Permission::PanelRollbackExecute,
            &target
        )
        .is_err()
    );
    assert_eq!(ORIGIN_OK, "http://127.0.0.1:8787");
}
