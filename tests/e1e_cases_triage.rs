mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::state::AppState;
use sunrise_panel::store::now_ms;
use sunrise_panel::wire::ActionRequest;

const ELYRA: &str = "018f9f64-4e7a-7c1a-9f0d-111111111111";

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

async fn get_json(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, get_with_bearer(uri, bearer)).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

async fn get_text_with_bearer(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, String) {
    let (status, _, text) = send(app, get_with_bearer(uri, bearer)).await;
    (status, text)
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

fn action_body(
    action: &str,
    kind: &str,
    target: Value,
    expected_revision: u64,
    idem: &str,
    reason: Option<&str>,
    input: Value,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": "e1e.panel",
        "action_id": action,
        "kind": kind,
        "target": target,
        "expected_revision": expected_revision,
        "idempotency_key": idem,
        "reason": reason,
        "input": input,
    })
}

async fn send_action(
    app: &axum::Router,
    state: &AppState,
    bearer: &str,
    mut body: Value,
) -> (StatusCode, Value) {
    let needs_step_up = matches!(body["kind"].as_str().unwrap_or(""), "player_ip_unmask")
        || (body["kind"].as_str() == Some("appeal_decide")
            && body["input"]["decision"].as_str() == Some("revoke"));
    if needs_step_up && body.get("step_up_token").is_none() {
        let kind = body["kind"].as_str().unwrap();
        let rev = body["expected_revision"].as_u64().unwrap_or(1);
        let token = issue_step_up(state, bearer, kind, &body, rev);
        body["step_up_token"] = json!(token);
    }
    let uri = format!(
        "/api/v1/panels/{}/actions/{}",
        body["panel_id"].as_str().unwrap(),
        body["action_id"].as_str().unwrap()
    );
    post(app, &uri, &body, bearer).await
}

#[tokio::test]
async fn e1e_player360_aggregation_masked_ip_and_audited_unmask() {
    let (_dir, state) = fixture_state("e1e-player360");
    let app = router(state.clone());

    let viewer = bearer_token(&state, "viewer", "network", "");
    let helper = bearer_token(&state, "helper", "network", "");
    let moderator = bearer_token(&state, "moderator", "network", "");
    let admin = bearer_token(&state, "admin", "server", "smp-main");

    // Viewer has no panel.players.read and is denied.
    let (status, _) = get_json(
        &app,
        &format!("/api/v1/servers/smp-main/players/{ELYRA}"),
        &viewer,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Helper and Moderator see the aggregated Player 360 view but only masked IP.
    for token in [&helper, &moderator] {
        let (status, body) = get_json(
            &app,
            &format!("/api/v1/servers/smp-main/players/{ELYRA}"),
            token,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let p = &body["player"];
        assert_eq!(p["player_id"], ELYRA);
        assert_eq!(p["ip_masked"], "203.0.113.•••");
        assert!(p["ip_unmasked"].is_null());
        assert_eq!(p["reports"].as_array().unwrap().len(), 2);
        assert_eq!(p["anticheat_groups"].as_array().unwrap().len(), 1);
        assert_eq!(p["anticheat_groups"][0]["count"], 3);
        assert!(!p["coreprotect"].as_array().unwrap().is_empty());
        assert_eq!(p["economy_accounts"][0]["balance"], 125000);
        assert_eq!(p["economy_transfers"].as_array().unwrap().len(), 2);
        assert!(!p["evidence"].as_array().unwrap().is_empty());
        assert!(!p["timeline"].as_array().unwrap().is_empty());
    }

    // SSR Player 360 keeps inventory and does not leak unmasked IP.
    let (status, html) = get_text_with_bearer(
        &app,
        &format!("/servers/smp-main/players/{ELYRA}?tab=modded_custom"),
        &moderator,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Player 360"));
    assert!(html.contains("CoreProtect summary"));
    assert!(html.contains("203.0.113.•••"));
    assert!(html.contains("OFFLINE SNAPSHOT"));
    assert!(!html.contains("onclick="));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("Unmask IP"));
    assert!(html.contains("data-action="));

    // Moderator lacks panel.ip.unmask -> 403 and no audit entry.
    let audit_before = state.store.list_audit(500, None).len();
    let body = action_body(
        "unmask",
        "player_ip_unmask",
        json!({"kind": "player", "server_id": "smp-main", "player_id": ELYRA}),
        1,
        "unmask-1",
        Some("investigate report rpt-0001"),
        json!({"kind": "player_ip_unmask", "server_id": "smp-main", "player_id": ELYRA}),
    );
    let (status, _) = send_action(&app, &state, &moderator, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin has permission, but step-up is mandatory.
    let mut no_step = body.clone();
    no_step["idempotency_key"] = json!("unmask-2");
    let (status, resp) = post(
        &app,
        "/api/v1/panels/e1e.panel/actions/unmask",
        &no_step,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "step_up_required");

    // With step-up, unmask succeeds, reveals IP, and writes an audit event visible in timeline.
    let mut ok_body = body;
    ok_body["idempotency_key"] = json!("unmask-3");
    let token = issue_step_up(&state, &admin, "player_ip_unmask", &ok_body, 1);
    ok_body["step_up_token"] = json!(token);
    let (status, resp) = send_action(&app, &state, &admin, ok_body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let revealed = resp["result"]["ip_unmasked"].as_str().unwrap();
    assert!(revealed.starts_with("203.0.113."));
    assert!(!revealed.contains('•'));

    let (status, body) = get_json(
        &app,
        &format!("/api/v1/servers/smp-main/players/{ELYRA}"),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["player"]["ip_unmasked"], revealed);

    // Helper still sees masked IP even after an audited unmask exists.
    let (_, helper_view) = get_json(
        &app,
        &format!("/api/v1/servers/smp-main/players/{ELYRA}"),
        &helper,
    )
    .await;
    assert!(helper_view["player"]["ip_unmasked"].is_null());

    let network_admin = bearer_token(&state, "admin", "network", "");
    let (_, audit) = get_json(&app, "/api/v1/audit?limit=100", &network_admin).await;
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["action_kind"] == "player_ip_unmask")
    );
    assert!(state.store.list_audit(500, None).len() > audit_before);
    assert!(state.store.verify_audit_chain().is_ok());
}

#[tokio::test]
async fn e1e_report_triage_flow_rbac_cas_reason_and_frozen_context() {
    let (dir, state) = fixture_state("e1e-reports");
    let app = router(state.clone());
    let helper = bearer_token(&state, "helper", "network", "");
    let moderator = bearer_token(&state, "moderator", "network", "");
    let moderator2 = bearer_token(&state, "moderator", "network", "");

    // Helper can read reports but cannot triage.
    let (status, list) = get_json(&app, "/api/v1/reports", &helper).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["reports"].as_array().unwrap().len(), 3);

    let (status, detail) = get_json(&app, "/api/v1/reports/rpt-0001", &helper).await;
    assert_eq!(status, StatusCode::OK);
    let ctx = &detail["report"]["frozen_context"];
    assert_eq!(ctx["combat_log"]["state"], "unavailable");
    assert_eq!(
        ctx["combat_log"]["reason"],
        "combat log source offline at capture time"
    );
    assert!(ctx["chat"]["data"].is_array());

    // Tampering with the source row does not change the report frozen context bytes captured at creation.
    let report_before = state.report("rpt-0001").unwrap();
    let snapshot_id = report_before.snapshot_evidence.id.clone();
    let original_sha = report_before.snapshot_evidence.sha256.clone();

    // Helper denied claim.
    let claim_target = json!({"kind": "report", "report_id": "rpt-0001"});
    let claim_input = json!({"kind": "report_claim", "report_id": "rpt-0001"});
    let claim = action_body(
        "claim",
        "report_claim",
        claim_target.clone(),
        1,
        "claim-h",
        None,
        claim_input.clone(),
    );
    let (status, _) = send_action(&app, &state, &helper, claim.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Concurrent claims: second using stale revision gets 409 stale_revision.
    let mut claim1 = action_body(
        "claim",
        "report_claim",
        claim_target.clone(),
        1,
        "claim-1",
        None,
        claim_input.clone(),
    );
    claim1["reason"] = json!("taking this report");
    let (status, resp1) = send_action(&app, &state, &moderator, claim1).await;
    assert_eq!(status, StatusCode::OK, "{resp1}");
    assert_eq!(resp1["new_revision"], 2);
    assert_eq!(resp1["result"]["state"], "claimed");

    let mut claim2 = action_body(
        "claim",
        "report_claim",
        claim_target.clone(),
        1,
        "claim-2",
        None,
        claim_input.clone(),
    );
    claim2["reason"] = json!("also taking this report");
    let (status, resp2) = send_action(&app, &state, &moderator2, claim2).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(resp2["code"], "stale_revision");
    assert_eq!(resp2["current_revision"], 2);

    // Escalate with note.
    let escalate = action_body(
        "escalate",
        "report_escalate",
        claim_target.clone(),
        2,
        "esc-1",
        Some("needs senior review"),
        json!({"kind": "report_escalate", "report_id": "rpt-0001", "note": "ESCALATED for senior staff"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, escalate).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["state"], "escalated");
    let rev = resp["new_revision"].as_u64().unwrap();

    // Close requires reason.
    let close_missing = action_body(
        "close",
        "report_close",
        claim_target.clone(),
        rev,
        "close-no-reason",
        None,
        json!({"kind": "report_close", "report_id": "rpt-0001", "disposition": "actioned"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, close_missing).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp["code"], "reason_required");

    let close = action_body(
        "close",
        "report_close",
        claim_target.clone(),
        rev,
        "close-1",
        Some("confirmed RMT and applied mute"),
        json!({"kind": "report_close", "report_id": "rpt-0001", "disposition": "actioned"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, close).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["state"], "closed");
    let rev = resp["new_revision"].as_u64().unwrap();

    // Closed report is immutable except append-only comments/escalation.
    let reopen_claim = action_body(
        "claim",
        "report_claim",
        claim_target.clone(),
        rev,
        "claim-closed",
        Some("reopen"),
        claim_input,
    );
    let (status, resp) = send_action(&app, &state, &moderator, reopen_claim).await;
    assert_ne!(status, StatusCode::OK, "{resp}");

    let comment = action_body(
        "comment",
        "report_comment",
        claim_target.clone(),
        rev,
        "comment-1",
        Some("post-close note"),
        json!({"kind": "report_comment", "report_id": "rpt-0001", "comment": "Append-only closure note"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, comment).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let rev = resp["new_revision"].as_u64().unwrap();

    let comment2 = action_body(
        "comment",
        "report_comment",
        claim_target,
        rev,
        "comment-2",
        Some("second note"),
        json!({"kind": "report_comment", "report_id": "rpt-0001", "comment": "Second append-only note"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, comment2).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["comment_count"], 3);

    // Audit chain has claim/escalate/close events, and frozen evidence still verifies.
    let (_, audit) = get_json(&app, "/api/v1/audit?limit=200", &moderator).await;
    let events = audit["events"].as_array().unwrap();
    for kind in [
        "report_claim",
        "report_escalate",
        "report_close",
        "report_comment",
    ] {
        assert!(
            events.iter().any(|e| e["action_kind"] == kind),
            "missing {kind}"
        );
    }
    let verified = state.store.verify_evidence(&snapshot_id).unwrap();
    assert_eq!(verified.sha256, original_sha);

    // Evidence tamper detection: corrupt the stored blob -> viewer refuses content and audits detection.
    let db_path = dir.0.join("panel.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE evidence SET body=?1 WHERE id=?2",
            rusqlite::params![b"tampered bytes".as_slice(), snapshot_id],
        )
        .unwrap();
    }
    let (status, body) =
        get_json(&app, &format!("/api/v1/evidence/{snapshot_id}"), &moderator).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "evidence_tampered");
    let (_, html) =
        get_text_with_bearer(&app, &format!("/evidence/{snapshot_id}"), &moderator).await;
    assert!(html.contains("TAMPER WARNING"));
    assert!(!html.contains("tampered bytes"));
    let (_, audit) = get_json(&app, "/api/v1/audit?limit=50", &moderator).await;
    assert!(
        audit["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action_kind"] == "evidence.tamper_detected")
    );
}

#[tokio::test]
async fn e1e_anticheat_human_queue_grouping_and_verdicts() {
    let (_dir, state) = fixture_state("e1e-anticheat");
    let app = router(state.clone());
    let helper = bearer_token(&state, "helper", "network", "");
    let moderator = bearer_token(&state, "moderator", "network", "");

    let (status, body) = get_json(&app, "/api/v1/anticheat", &helper).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["auto_ban"], false);
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    let reach_key = groups
        .iter()
        .find(|g| g["suspect_id"] == ELYRA && g["check"] == "reach")
        .unwrap()["group_key"]
        .as_str()
        .unwrap()
        .to_string();
    let reach = groups.iter().find(|g| g["group_key"] == reach_key).unwrap();
    assert_eq!(reach["count"], 3);
    assert_eq!(reach["ping_ms"], 184);
    assert!(reach["first_seen_ms"].as_u64().unwrap() < reach["last_seen_ms"].as_u64().unwrap());
    assert!(groups.iter().any(|g| g["check"] == "unknown_check"));

    // Helper lacks review permission.
    let target = json!({"kind": "panel"});
    let decision_input =
        json!({"kind": "anticheat_decision", "item_id": reach_key, "decision": "false_positive"});
    let body_req = action_body(
        "decide",
        "anticheat_decision",
        target.clone(),
        1,
        "ac-helper",
        Some("looks like lag"),
        decision_input.clone(),
    );
    let (status, _) = send_action(&app, &state, &helper, body_req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Moderator requires reason.
    let no_reason = action_body(
        "decide",
        "anticheat_decision",
        target.clone(),
        1,
        "ac-no-reason",
        None,
        decision_input.clone(),
    );
    let (status, resp) = send_action(&app, &state, &moderator, no_reason).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp["code"], "reason_required");

    // Human verdict recorded with revision bump; no punishment/auto-ban is created.
    let punishments_before = state.mutations.lock().unwrap().punishments().len();
    let req = action_body(
        "decide",
        "anticheat_decision",
        target.clone(),
        1,
        "ac-1",
        Some("lag spike explains reach flags"),
        json!({
            "kind": "anticheat_decision",
            "item_id": reach_key,
            "decision": "false_positive",
            "evidence_ids": ["0195f1f2-0000-7000-8000-000000000c01"],
            "note": "checked combat slice"
        }),
    );
    let (status, resp) = send_action(&app, &state, &moderator, req).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["verdict"], "false_positive");
    assert_eq!(resp["result"]["auto_ban"], false);
    assert_eq!(resp["new_revision"], 2);

    let (_, body) = get_json(&app, "/api/v1/anticheat", &moderator).await;
    let reach = body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["group_key"] == reach_key)
        .unwrap();
    assert_eq!(reach["verdict"], "false_positive");
    assert_eq!(reach["revision"], 2);
    assert!(!reach["evidence"].as_array().unwrap().is_empty());

    // Stale revision rejected.
    let stale = action_body(
        "decide",
        "anticheat_decision",
        target,
        1,
        "ac-stale",
        Some("second opinion"),
        decision_input,
    );
    let (status, resp) = send_action(&app, &state, &moderator, stale).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(resp["code"], "stale_revision");
    assert_eq!(
        state.mutations.lock().unwrap().punishments().len(),
        punishments_before
    );
}

#[tokio::test]
async fn e1e_economy_read_only_conservation_and_case_linking() {
    let (_dir, state) = fixture_state("e1e-economy");
    let app = router(state.clone());
    let helper = bearer_token(&state, "helper", "network", "");
    let moderator = bearer_token(&state, "moderator", "network", "");

    let (status, health) = get_json(&app, "/api/v1/economy", &helper).await;
    assert_eq!(status, StatusCode::OK);
    let h = &health["health"];
    assert_eq!(h["read_only"], true);
    assert_eq!(h["conservation_ok"], true);
    assert_eq!(h["total_supply"], 270000);
    assert_eq!(h["anomalies"].as_array().unwrap().len(), 2);
    assert_eq!(h["new_account_spikes"].as_array().unwrap().len(), 1);
    assert_eq!(h["top_balances"][0]["player_id"], ELYRA);
    assert!(
        h["conservation_checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["ok"] == true)
    );
    assert!(h["anomalies"][0]["linked_case_id"].is_null());
    let supply_before = h["total_supply"].as_i64().unwrap();

    // Helper denied economy case mutations (panel.economy.case).
    let create_input = json!({
        "kind": "economy_case_create",
        "subject_player_id": "018f9f64-4e7a-7c1a-9f0d-333333333333",
        "anomaly_ids": ["anom-0001", "anom-0002"],
        "title": "Sprout new-account wealth spike",
        "note": "User reported sudden wealth"
    });
    let create_req = action_body(
        "create_case",
        "economy_case_create",
        json!({"kind": "panel"}),
        1,
        "case-h",
        Some("open dupe case"),
        create_input.clone(),
    );
    let (status, _) = send_action(&app, &state, &helper, create_req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Moderator creates case linked to anomaly evidence; anomaly becomes linked.
    let create_req = action_body(
        "create_case",
        "economy_case_create",
        json!({"kind": "panel"}),
        1,
        "case-1",
        Some("open dupe case"),
        create_input,
    );
    let (status, resp) = send_action(&app, &state, &moderator, create_req).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let case_id = resp["result"]["case_id"].as_str().unwrap().to_string();
    assert_eq!(
        resp["result"]["linked_anomaly_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        resp["result"]["linked_evidence_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let rev = resp["new_revision"].as_u64().unwrap();

    let (status, health) = get_json(&app, "/api/v1/economy", &moderator).await;
    assert_eq!(status, StatusCode::OK);
    let h = &health["health"];
    let linked = h["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["anomaly_id"] == "anom-0001")
        .unwrap();
    assert_eq!(linked["linked_case_id"], case_id);
    assert_eq!(
        h["total_supply"], supply_before,
        "read-only monitor must not mutate balances"
    );
    assert_eq!(h["conservation_ok"], true);

    // Update case with note + investigation status; stale revision rejected; audit complete.
    let update = action_body(
        "update_case",
        "economy_case_update",
        json!({"kind": "case", "case_id": case_id}),
        rev,
        "case-upd-1",
        Some("investigating ledger slice"),
        json!({
            "kind": "economy_case_update",
            "case_id": case_id,
            "status": "investigating",
            "note": "linked ledger slice confirms spike",
            "evidence_ids": ["0195f1f2-0000-7000-8000-000000000d01"]
        }),
    );
    let (status, resp) = send_action(&app, &state, &moderator, update.clone()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["status"], "investigating");

    let (status, resp) = send_action(&app, &state, &moderator, update).await;
    assert_eq!(status, StatusCode::OK, "idempotent replay");
    assert_eq!(resp["outcome"], "already_applied");

    let (_, case) = get_json(
        &app,
        &format!("/api/v1/economy/cases/{case_id}"),
        &moderator,
    )
    .await;
    assert_eq!(case["case"]["status"], "investigating");
    assert_eq!(case["case"]["notes"].as_array().unwrap().len(), 2);
    assert!(case["case"]["evidence"].as_array().unwrap().len() >= 2);

    let (status, html) = get_text_with_bearer(&app, "/economy", &helper).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Economy Health"));
    assert!(html.contains("Read-only"));
    assert!(html.contains(&case_id));

    let (_, audit) = get_json(&app, "/api/v1/audit?limit=100", &moderator).await;
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["action_kind"] == "economy_case_create")
    );
    assert!(
        events
            .iter()
            .any(|e| e["action_kind"] == "economy_case_update")
    );
}

#[tokio::test]
async fn e1e_staff_sla_handover_appeals_and_liveops() {
    let (_dir, state) = fixture_state("e1e-staff");
    let app = router(state.clone());
    let helper = bearer_token(&state, "helper", "network", "");
    let moderator = bearer_token(&state, "moderator", "network", "");

    // Staff Ops view deterministic SLA and staff load.
    let (status, staff) = get_json(&app, "/api/v1/staff", &helper).await;
    assert_eq!(status, StatusCode::OK);
    let ops = &staff["staff"];
    assert_eq!(ops["queues"].as_array().unwrap().len(), 3);
    assert_eq!(ops["unclaimed_aging"].as_array().unwrap().len(), 2);
    assert_eq!(ops["staff_load"][0]["staff_id"], "moderator:mod-1");
    assert_eq!(ops["handover"]["revision"], 1);
    assert!(!ops["sla_overdue"].as_array().unwrap().is_empty());

    // Handover note length capped, revisioned, audited, permission gated (helper allowed).
    let long_note = "x".repeat(4097);
    let too_long = action_body(
        "handover",
        "staff_handover_write",
        json!({"kind": "panel"}),
        1,
        "ho-long",
        None,
        json!({"kind": "staff_handover_write", "note": long_note}),
    );
    let (status, _) = send_action(&app, &state, &helper, too_long).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let handover = action_body(
        "handover",
        "staff_handover_write",
        json!({"kind": "panel"}),
        1,
        "ho-1",
        None,
        json!({
            "kind": "staff_handover_write",
            "note": "Shift change: watch Sprout economy case",
            "unresolved_items": ["case open", "rpt-0001 unclaimed"]
        }),
    );
    let (status, resp) = send_action(&app, &state, &helper, handover).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["new_revision"], 2);
    assert_eq!(resp["result"]["unresolved_count"], 2);

    // Viewer can't write handover.
    let viewer = bearer_token(&state, "viewer", "network", "");
    let handover2 = action_body(
        "handover2",
        "staff_handover_write",
        json!({"kind": "panel"}),
        2,
        "ho-viewer",
        None,
        json!({"kind": "staff_handover_write", "note": "not allowed"}),
    );
    let (status, _) = send_action(&app, &state, &viewer, handover2).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, html) = get_text_with_bearer(&app, "/staff", &helper).await;
    assert!(html.contains("Staff Ops"));
    assert!(html.contains("Shift change: watch Sprout economy case"));

    // Live-ops scheduler rejects past time, absurd time and invalid timezone.
    let now = now_ms();
    let past = action_body(
        "lo-past",
        "liveops_schedule",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "lo-past",
        Some("schedule event"),
        json!({"kind": "liveops_schedule", "server_id": "smp-main", "at_ms": now.saturating_sub(1000), "action": "announcement"}),
    );
    let (status, _) = send_action(&app, &state, &moderator, past).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let absurd = action_body(
        "lo-absurd",
        "liveops_schedule",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "lo-absurd",
        Some("schedule event"),
        json!({"kind": "liveops_schedule", "server_id": "smp-main", "at_ms": now + 10 * 365 * 24 * 3600 * 1000, "action": "announcement"}),
    );
    let (status, _) = send_action(&app, &state, &moderator, absurd).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let bad_tz = action_body(
        "lo-tz",
        "liveops_schedule",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "lo-tz",
        Some("schedule event"),
        json!({"kind": "liveops_schedule", "server_id": "smp-main", "at_ms": now + 3_600_000, "action": "announcement", "timezone": "Mars/Phobos"}),
    );
    let (status, _) = send_action(&app, &state, &moderator, bad_tz).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let good = action_body(
        "lo-good",
        "liveops_schedule",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "lo-good",
        Some("schedule event"),
        json!({"kind": "liveops_schedule", "server_id": "smp-main", "at_ms": now + 3_600_000, "action": "announcement", "timezone": "Europe/Paris", "message": "Double XP hour", "schedule_id": "lo-0001"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, good.clone()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["status"], "scheduled");
    let (_, replay) = send_action(&app, &state, &moderator, good).await;
    assert_eq!(replay["outcome"], "already_applied");

    let cancel = action_body(
        "lo-cancel",
        "liveops_cancel",
        json!({"kind": "server", "server_id": "smp-main"}),
        2,
        "lo-cancel-1",
        Some("cancelled due to maintenance"),
        json!({"kind": "liveops_cancel", "schedule_id": "lo-0001"}),
    );
    let (status, resp) = send_action(&app, &state, &moderator, cancel).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["status"], "cancelled");

    let (status, liveops) = get_json(&app, "/api/v1/liveops", &moderator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(liveops["schedules"][0]["status"], "cancelled");
    assert!(state.store.verify_audit_chain().is_ok());
}

#[tokio::test]
async fn e1e_anticheat_groups_are_isolated_per_server() {
    let (_dir, state) = fixture_state("e1e-anticheat-isolation");
    let app = router(state.clone());
    let helper = bearer_token(&state, "helper", "network", "");
    let mod_events = bearer_token(&state, "moderator", "server", "events");

    let now = now_ms();
    let ev_events = "0195f1f2-0000-7000-8000-000000000c99";
    let body = b"{\"slice\":\"events reach flags\"}";
    state
        .store
        .put_evidence_with_id(
            ev_events,
            "combat_log_slice",
            Some("events"),
            &sunrise_panel::store::sha256_hex(body),
            "application/json",
            body,
            now,
        )
        .unwrap();
    {
        let mut engine = state.mutations.lock().unwrap();
        engine.record_anticheat_violation(sunrise_panel::e1e::AnticheatViolation {
            id: "ac-events-1".into(),
            server_id: "events".into(),
            suspect_id: ELYRA.into(),
            suspect_name: "Elyra".into(),
            check: "reach".into(),
            detail: "distance 4.4 blocks".into(),
            ping_ms: 30,
            tps: 19.9,
            flagged_at_ms: now,
            evidence: Vec::new(),
        });
    }

    // Network helper sees both servers as separate groups with distinct keys.
    let (status, body) = get_json(&app, "/api/v1/anticheat", &helper).await;
    assert_eq!(status, StatusCode::OK);
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 4);
    let smp_key = groups
        .iter()
        .find(|g| g["server_id"] == "smp-main" && g["check"] == "reach")
        .unwrap()["group_key"]
        .as_str()
        .unwrap()
        .to_string();
    let events_key = groups.iter().find(|g| g["server_id"] == "events").unwrap()["group_key"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(smp_key, events_key);
    assert!(smp_key.starts_with("smp-main::"));
    assert!(events_key.starts_with("events::"));

    // Server(B)-scoped moderator can only read Server(B) groups.
    let (status, body) = get_json(&app, "/api/v1/anticheat", &mod_events).await;
    assert_eq!(status, StatusCode::OK);
    let scoped = body["groups"].as_array().unwrap();
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0]["server_id"], "events");
    assert_eq!(scoped[0]["group_key"], events_key);

    // Cross-server verdict attempt targeting Server(B) with a Server(A) group is denied.
    let cross_group = action_body(
        "decide-cross-group",
        "anticheat_decision",
        json!({"kind": "player", "server_id": "events", "player_id": ELYRA}),
        1,
        "ac-cross-group",
        Some("attempt cross-server verdict"),
        json!({"kind": "anticheat_decision", "item_id": smp_key, "decision": "false_positive"}),
    );
    let (status, resp) = send_action(&app, &state, &mod_events, cross_group).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");

    // Cross-server evidence attachment is denied even on an in-scope group.
    let cross_evidence = action_body(
        "decide-cross-evidence",
        "anticheat_decision",
        json!({"kind": "player", "server_id": "events", "player_id": ELYRA}),
        1,
        "ac-cross-evidence",
        Some("attempt cross-server evidence"),
        json!({
            "kind": "anticheat_decision",
            "item_id": events_key,
            "decision": "inconclusive",
            "evidence_ids": ["0195f1f2-0000-7000-8000-000000000c01"]
        }),
    );
    let (status, resp) = send_action(&app, &state, &mod_events, cross_evidence).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");

    // Matching-server verdict with Server(B) evidence succeeds.
    let ok = action_body(
        "decide-events",
        "anticheat_decision",
        json!({"kind": "player", "server_id": "events", "player_id": ELYRA}),
        1,
        "ac-events-ok",
        Some("review events flags"),
        json!({
            "kind": "anticheat_decision",
            "item_id": events_key,
            "decision": "false_positive",
            "evidence_ids": [ev_events]
        }),
    );
    let (status, resp) = send_action(&app, &state, &mod_events, ok).await;
    assert_eq!(status, StatusCode::OK, "{status} {resp}");
}
