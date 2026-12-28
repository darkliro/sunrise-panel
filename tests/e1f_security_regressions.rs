mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::state::AppState;
use sunrise_panel::store::{now_ms, sha256_hex};
use sunrise_panel::wire::ActionRequest;

const ELYRA: &str = "018f9f64-4e7a-7c1a-9f0d-111111111111";
const REPORT_EVIDENCE: &str = "0195f1f2-0000-7000-8000-000000000b01";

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

async fn get_status(app: &axum::Router, uri: &str, bearer: &str) -> StatusCode {
    let (status, _, _) = send(app, get_with_bearer(uri, bearer)).await;
    status
}

async fn get_json(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, get_with_bearer(uri, bearer)).await;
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

#[tokio::test]
async fn e1f_read_pages_and_apis_enforce_rbac_and_server_scope() {
    let (_dir, state) = fixture_state("e1f-rbac");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer_net = bearer_token(&state, "viewer", "network", "");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");
    let viewer_events = bearer_token(&state, "viewer", "server", "events");
    let helper_net = bearer_token(&state, "helper", "network", "");

    let config_root = state.config_root();
    std::fs::create_dir_all(&config_root).unwrap();
    std::fs::write(
        config_root.join("server.toml"),
        "motd = \"Sunrise SMP\"\nmax_players = 60\nview_distance = 12\n",
    )
    .unwrap();

    // Server-scoped viewer reads its own metrics/logs/chunks/console and is denied on other servers.
    assert_eq!(
        get_status(&app, "/api/v1/servers/smp-main/metrics", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/events/metrics", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/smp-main/logs", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/events/logs", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/events/logs/stream", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/servers/smp-main/console", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/servers/events/console", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/servers/smp-main/chunks", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/servers/events/chunks", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/servers/smp-main/chunks/3/-2", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/servers/events/chunks/3/-2", &viewer_smp).await,
        StatusCode::FORBIDDEN
    );

    // Server-scoped admin is denied on other servers' config/perms/files pages and APIs.
    assert_eq!(
        get_status(&app, "/servers/smp-main/config", &admin_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/servers/events/config", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/smp-main/config", &admin_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/events/config", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/permissions", &admin_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/permissions", &admin_events).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/smp-main/permissions", &admin_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/api/v1/servers/events/permissions", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get_status(&app, "/files", &admin_smp).await, StatusCode::OK);
    assert_eq!(
        get_status(&app, "/files", &admin_events).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/files?path=.", &admin_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/api/v1/files?path=.", &admin_events).await,
        StatusCode::FORBIDDEN
    );

    // Viewer lacks config/perms/files/audit/evidence read permissions.
    for (path, token) in [
        ("/servers/smp-main/config", &viewer_net),
        ("/api/v1/servers/smp-main/config", &viewer_net),
        ("/permissions", &viewer_net),
        ("/api/v1/servers/smp-main/permissions", &viewer_net),
        ("/files", &viewer_net),
        ("/api/v1/files?path=.", &viewer_net),
        ("/audit", &viewer_net),
        ("/api/v1/audit", &viewer_net),
        (&format!("/evidence/{REPORT_EVIDENCE}"), &viewer_net),
        (&format!("/api/v1/evidence/{REPORT_EVIDENCE}"), &viewer_net),
    ] {
        assert_eq!(
            get_status(&app, path, token).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }

    // Global audit is network-scoped: server-scoped admin is denied, network helper is allowed.
    assert_eq!(
        get_status(&app, "/api/v1/audit", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/audit", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    let (_, audit) = get_json(&app, "/api/v1/audit?limit=5", &helper_net).await;
    let event_id = audit["events"][0]["event_id"]
        .as_str()
        .expect("audit event")
        .to_string();
    assert_eq!(
        get_status(&app, &format!("/audit/{event_id}"), &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/audit", &helper_net).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, &format!("/audit/{event_id}"), &helper_net).await,
        StatusCode::OK
    );

    // Evidence authorization follows the evidence kind's read permission and server scope.
    assert_eq!(
        get_status(
            &app,
            &format!("/api/v1/evidence/{REPORT_EVIDENCE}"),
            &admin_smp
        )
        .await,
        StatusCode::OK
    );
    for token in [&viewer_net, &admin_events] {
        assert_eq!(
            get_status(&app, &format!("/api/v1/evidence/{REPORT_EVIDENCE}"), token).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get_status(&app, &format!("/evidence/{REPORT_EVIDENCE}"), token).await,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        get_status(&app, &format!("/evidence/{REPORT_EVIDENCE}"), &helper_net).await,
        StatusCode::OK
    );

    let global_body = b"global evidence";
    state
        .store
        .put_evidence_with_id(
            "global-evidence-1",
            "report_snapshot",
            None,
            &sha256_hex(global_body),
            "text/plain",
            global_body,
            now_ms(),
        )
        .unwrap();
    assert_eq!(
        get_status(&app, "/api/v1/evidence/global-evidence-1", &admin_smp).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/api/v1/evidence/global-evidence-1", &helper_net).await,
        StatusCode::OK
    );

    // Panel pages and API honor server scope.
    assert_eq!(
        get_status(&app, "/panels/spark.tps", &viewer_smp).await,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/panels/spark.tps", &viewer_events).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/servers/smp-main/panels", &viewer_events).await,
        StatusCode::FORBIDDEN
    );
    let (status, panels) = get_json(&app, "/api/v1/panels", &viewer_events).await;
    assert_eq!(status, StatusCode::OK);
    assert!(panels["panels"].as_array().unwrap().is_empty());
    let (status, panels) = get_json(&app, "/api/v1/panels", &viewer_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!panels["panels"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn e1f_config_evidence_redacts_secrets_and_evidence_is_immutable() {
    let (_dir, state) = fixture_state("e1f-config-evidence");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer = bearer_token(&state, "viewer", "network", "");
    let config_root = state.config_root();
    std::fs::create_dir_all(&config_root).unwrap();
    let file_path = config_root.join("server.toml");
    let original = "motd = \"Sunrise SMP\"\nmax_players = 60\nview_distance = 12\ndifficulty = \"normal\"\n\n[rcon]\nenabled = true\npassword = \"hunter2\"\n";
    std::fs::write(&file_path, original).unwrap();
    let base_sha = sha256_hex(original.as_bytes());

    let mut apply_body = json!({
        "schema_version": 1,
        "panel_id": "config.panel",
        "action_id": "apply",
        "kind": "config_apply",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "e1f-config-apply-1",
        "reason": "Raise view distance and rotate rcon password",
        "input": {
            "kind": "config_apply",
            "server_id": "smp-main",
            "file": "server.toml",
            "patch": {"ops": [
                {"op": "replace", "path": "/view_distance", "value": 16},
                {"op": "replace", "path": "/rcon/password", "value": "newsecret"}
            ]},
            "base_sha256": base_sha
        }
    });
    let st = issue_step_up(&state, &admin, "config_apply", &apply_body, 1);
    apply_body["step_up_token"] = json!(st);
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/panels/config.panel/actions/apply",
            &apply_body,
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let applied: Value = serde_json::from_str(&text).unwrap();
    let snapshot_id = applied["result"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let apply_evidence = applied["result"]["evidence"].as_array().unwrap().clone();
    assert_eq!(apply_evidence.len(), 2);
    for ev in &apply_evidence {
        let id = ev["id"].as_str().unwrap();
        let record = state
            .store
            .verify_evidence(id)
            .expect("config evidence verifies");
        let body = String::from_utf8_lossy(&record.body);
        assert!(!body.contains("hunter2"), "leaked original secret: {body}");
        assert!(!body.contains("newsecret"), "leaked new secret: {body}");
        assert!(
            body.contains("[REDACTED]"),
            "missing redaction marker: {body}"
        );
    }

    // Evidence rows are append-only: re-inserting an existing id is rejected.
    let first_id = apply_evidence[0]["id"].as_str().unwrap().to_string();
    let rejected = state.store.put_evidence_with_id(
        &first_id,
        "config_snapshot",
        Some("smp-main"),
        &sha256_hex(b"overwrite"),
        "text/plain",
        b"overwrite",
        now_ms(),
    );
    assert!(rejected.is_err());
    assert!(state.store.verify_evidence(&first_id).is_ok());

    // Unauthorized roles/scopes cannot read config evidence; server admin can.
    assert_eq!(
        get_status(&app, &format!("/api/v1/evidence/{first_id}"), &admin).await,
        StatusCode::OK
    );
    for token in [&viewer, &admin_events] {
        assert_eq!(
            get_status(&app, &format!("/api/v1/evidence/{first_id}"), token).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get_status(&app, &format!("/evidence/{first_id}"), token).await,
            StatusCode::FORBIDDEN
        );
    }

    let mut undo_body = json!({
        "schema_version": 1,
        "panel_id": "config.panel",
        "action_id": "undo",
        "kind": "config_undo",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 2,
        "idempotency_key": "e1f-config-undo-1",
        "reason": "Undo config change after verification",
        "input": {
            "kind": "config_undo",
            "server_id": "smp-main",
            "file": "server.toml",
            "snapshot_id": snapshot_id
        }
    });
    let st = issue_step_up(&state, &admin, "config_undo", &undo_body, 2);
    undo_body["step_up_token"] = json!(st);
    let (status, _, text) = send(
        &app,
        post_json(
            "/api/v1/panels/config.panel/actions/undo",
            &undo_body,
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let undone: Value = serde_json::from_str(&text).unwrap();
    for ev in undone["result"]["evidence"].as_array().unwrap() {
        let id = ev["id"].as_str().unwrap();
        let record = state
            .store
            .verify_evidence(id)
            .expect("undo evidence verifies");
        let body = String::from_utf8_lossy(&record.body);
        assert!(!body.contains("hunter2"), "leaked original secret: {body}");
        assert!(!body.contains("newsecret"), "leaked new secret: {body}");
        assert!(
            body.contains("[REDACTED]"),
            "missing redaction marker: {body}"
        );
    }
    assert_eq!(std::fs::read_to_string(&file_path).unwrap(), original);
}

#[tokio::test]
async fn e1f_player_ip_unmask_audit_never_contains_raw_ip() {
    let (_dir, state) = fixture_state("e1f-unmask-audit");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let mut body = json!({
        "schema_version": 1,
        "panel_id": "e1e.panel",
        "action_id": "unmask",
        "kind": "player_ip_unmask",
        "target": {"kind": "player", "server_id": "smp-main", "player_id": ELYRA},
        "expected_revision": 1,
        "idempotency_key": "e1f-unmask-1",
        "reason": "investigate report rpt-0001",
        "input": {"kind": "player_ip_unmask", "server_id": "smp-main", "player_id": ELYRA}
    });
    let st = issue_step_up(&state, &admin, "player_ip_unmask", &body, 1);
    body["step_up_token"] = json!(st);
    let (status, _, text) = send(
        &app,
        post_json("/api/v1/panels/e1e.panel/actions/unmask", &body, &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let resp: Value = serde_json::from_str(&text).unwrap();
    let revealed = resp["result"]["ip_unmasked"]
        .as_str()
        .expect("unmasked ip")
        .to_string();
    assert!(revealed.starts_with("203.0.113."));
    let audit_event_id = resp["audit_event_id"].as_str().unwrap().to_string();

    let audit = state
        .store
        .list_audit(500, None)
        .into_iter()
        .find(|e| e.action_kind == "player_ip_unmask")
        .expect("unmask audit event");
    assert!(!audit.payload.contains(&revealed), "{}", audit.payload);
    assert!(audit.payload.contains("203.0.113.•••"));
    assert!(audit.payload.contains(&sha256_hex(revealed.as_bytes())));
    assert!(audit.payload.contains(ELYRA));

    let stored = state
        .mutations
        .lock()
        .unwrap()
        .unmask_record("smp-main", ELYRA)
        .expect("unmask record");
    assert_eq!(stored.audit_event_id, audit_event_id);
}

#[tokio::test]
async fn e1f_heartbeat_rejects_spoofed_mtls_headers_without_hmac() {
    let (_dir, state) = fixture_state("e1f-heartbeat");
    let app = router(state.clone());
    let (node_id, _) = state.enroll_node("node-e1f", "E1F Node").unwrap();
    let body = json!({"node_id": node_id, "sent_at_ms": now_ms()}).to_string();

    for headers in [
        vec![
            ("x-sunrise-node-id", node_id.as_str()),
            ("x-sunrise-client-cert-cn", node_id.as_str()),
        ],
        vec![
            ("x-sunrise-node-id", node_id.as_str()),
            ("x-sunrise-mtls-node-id", node_id.as_str()),
        ],
        vec![
            ("x-sunrise-client-cert-cn", node_id.as_str()),
            ("x-sunrise-mtls-node-id", node_id.as_str()),
        ],
    ] {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/v1/node-agent/heartbeat")
            .header("host", "127.0.0.1")
            .header(CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let mut req = builder.body(Body::from(body.clone())).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
        let (status, _, text) = send(&app, req).await;
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
            "{status}: {text}"
        );
    }
}

#[tokio::test]
async fn e1f_legacy_files_routes_never_escape_smp_main_root() {
    let (_dir, state) = fixture_state("e1f-legacy-files-scope");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let root = state.server_data_root();
    std::fs::create_dir_all(root.join("smp-main")).unwrap();
    std::fs::create_dir_all(root.join("events")).unwrap();
    std::fs::create_dir_all(root.join("backups/smp-main")).unwrap();
    std::fs::write(root.join("smp-main/allowed.txt"), "allowed").unwrap();
    std::fs::write(root.join("events/secret.txt"), "EVENTS-SECRET").unwrap();
    std::fs::write(root.join("backups/smp-main/manifest.txt"), "BACKUP-SECRET").unwrap();

    let (status, _, listing) =
        send(&app, get_with_bearer("/api/v1/files?path=.", &admin_smp)).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    assert!(listing.contains("allowed.txt"), "{listing}");
    assert!(!listing.contains("events"), "{listing}");
    assert!(!listing.contains("backups"), "{listing}");

    for path in [
        "events",
        "events/secret.txt",
        "../events/secret.txt",
        "backups",
        "backups/smp-main/manifest.txt",
    ] {
        let (status, _, body) = send(
            &app,
            get_with_bearer(&format!("/api/v1/files?path={path}"), &admin_smp),
        )
        .await;
        assert_ne!(status, StatusCode::OK, "list path={path} body={body}");
        assert!(!body.contains("EVENTS-SECRET"), "{body}");
        assert!(!body.contains("BACKUP-SECRET"), "{body}");

        let (status, _, body) = send(
            &app,
            get_with_bearer(&format!("/api/v1/files/read?path={path}"), &admin_smp),
        )
        .await;
        assert_ne!(status, StatusCode::OK, "read path={path} body={body}");
        assert!(!body.contains("EVENTS-SECRET"), "{body}");
        assert!(!body.contains("BACKUP-SECRET"), "{body}");
    }
    let (status, _, file) = send(
        &app,
        get_with_bearer("/api/v1/files/read?path=allowed.txt", &admin_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{file}");
    assert!(file.contains("allowed"));

    let (status, _, page) = send(&app, get_with_bearer("/files", &admin_smp)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("allowed.txt"));
    assert!(!page.contains("secret"));
    assert!(!page.contains("backups"));
}
