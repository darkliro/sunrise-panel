mod common;

use std::collections::HashSet;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send, test_config};
use serde_json::{Value, json};
use sunrise_panel::fleet::{GameInstance, NodeHeartbeat, SystemdUnitStatus, heartbeat_signature};
use sunrise_panel::state::AppState;
use sunrise_panel::store::now_ms;
use sunrise_panel::wire::ActionRequest;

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
    mut body: Value,
) -> (StatusCode, Value) {
    let destructive = matches!(
        body["input"]["kind"].as_str().unwrap_or(""),
        "proxy_backend_remove" | "proxy_transfer_player"
    );
    if destructive && body.get("step_up_token").is_none() {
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
        "input": input,
    })
}

fn signed_heartbeat_request(node_id: &str, secret: &str, body: &Value) -> Request<Body> {
    let bytes = body.to_string();
    let sig = heartbeat_signature(secret, bytes.as_bytes());
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/v1/node-agent/heartbeat")
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json")
        .header("x-sunrise-node-id", node_id)
        .header("x-sunrise-signature", sig)
        .body(Body::from(bytes))
        .expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

fn sample_heartbeat(node_id: &str, sent_at_ms: u64) -> NodeHeartbeat {
    NodeHeartbeat {
        node_id: node_id.to_string(),
        sent_at_ms,
        cpu_pct: 12.5,
        steal_pct: 1.5,
        ram_used_bytes: 4_000_000_000,
        ram_total_bytes: 16_000_000_000,
        swap_used_bytes: 0,
        swap_total_bytes: 0,
        disk_used_bytes: 40_000_000_000,
        disk_total_bytes: 100_000_000_000,
        disk_used_inodes: 1_000_000,
        disk_total_inodes: 10_000_000,
        nvme_util_pct: 22.0,
        load_1: 0.8,
        net_rx_bytes_per_sec: 2_500_000,
        net_tx_bytes_per_sec: 1_250_000,
        systemd_units: vec![SystemdUnitStatus {
            unit: "sunrise-node-agent.service".into(),
            active: true,
            state: "active".into(),
        }],
        game_instances: vec![GameInstance {
            server_id: "smp-e1d".into(),
            pid: Some(4242),
            cpu_pct: 18.0,
            rss_bytes: 600_000_000,
            online_players: Some(3),
            tps: Some(19.8),
        }],
        agent_version: Some("0.1.0-test".into()),
    }
}

#[tokio::test]
async fn e1d_node_enrollment_heartbeat_revocation_and_stale_persistence() {
    let (dir, state) = fixture_state("e1d-fleet");
    let app = router(state.clone());

    let (node_id, secret) = state.enroll_node("node-e1d-a", "E1D Node A").unwrap();
    assert_eq!(node_id, "node-e1d-a");

    // Unknown node is rejected.
    let body = serde_json::to_value(sample_heartbeat("node-ghost", now_ms())).unwrap();
    let (status, _, text) =
        send(&app, signed_heartbeat_request("node-ghost", "wrong", &body)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");

    // Wrong signature is rejected for an enrolled node.
    let body = serde_json::to_value(sample_heartbeat("node-e1d-a", now_ms())).unwrap();
    let (status, _, _) = send(
        &app,
        signed_heartbeat_request("node-e1d-a", "wrong-secret", &body),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid HMAC heartbeat is accepted and shown in fleet health.
    let (status, _, text) =
        send(&app, signed_heartbeat_request("node-e1d-a", &secret, &body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");

    let (status, fleet) = get_json(
        &app,
        "/api/v1/fleet",
        &bearer_token(&state, "viewer", "network", ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let node = fleet["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == "node-e1d-a")
        .expect("enrolled node listed");
    assert_eq!(node["stale"], false);
    assert_eq!(node["status"], "online");
    assert_eq!(node["cpu_pct"], 12.5);
    assert_eq!(node["steal_pct"], 1.5);
    assert_eq!(node["net_rx_bytes_per_sec"], 2_500_000);
    assert_eq!(
        node["systemd_units"][0]["unit"],
        "sunrise-node-agent.service"
    );
    assert_eq!(node["game_instances"][0]["server_id"], "smp-e1d");
    assert_eq!(node["actions_disabled"], false);

    // Fixture node attributes its game instance to the right server.
    let pc = fleet["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == "pc-fixe")
        .unwrap();
    assert_eq!(pc["game_instances"][0]["server_id"], "smp-main");
    assert_eq!(pc["game_instances"][0]["attributed"], true);

    // SSR fleet health renders CPU/steal/RAM/NVMe/network/units/instances.
    let (status, _, html) = send(&app, {
        let mut r = Request::builder()
            .method("GET")
            .uri("/")
            .header("host", "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
        r
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Fleet Health"));
    assert!(html.contains("node-e1d-a"));
    assert!(html.contains("12.5%"));
    assert!(html.contains("sunrise-node-agent.service"));
    assert!(html.contains("smp-e1d"));

    // Spoofed identity headers never bypass HMAC verification.
    for header in ["x-sunrise-client-cert-cn", "x-sunrise-mtls-node-id"] {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/node-agent/heartbeat")
            .header("host", "127.0.0.1")
            .header(CONTENT_TYPE, "application/json")
            .header("x-sunrise-node-id", "node-e1d-a")
            .header(header, "node-e1d-a")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
        let (status, _, text) = send(&app, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{header}: {text}");
    }
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/v1/node-agent/heartbeat")
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json")
        .header("x-sunrise-client-cert-cn", "node-e1d-a")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    let (status, _, text) = send(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");

    // Revoked node is rejected and marked revoked in fleet view.
    assert!(state.revoke_node("node-e1d-a"));
    let (status, _, text) =
        send(&app, signed_heartbeat_request("node-e1d-a", &secret, &body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let (_, fleet) = get_json(
        &app,
        "/api/v1/fleet",
        &bearer_token(&state, "viewer", "network", ""),
    )
    .await;
    let revoked = fleet["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == "node-e1d-a")
        .unwrap();
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(revoked["revoked"], true);
    assert_eq!(revoked["actions_disabled"], true);

    // Fresh node with an old sent_at_ms becomes stale with age and disabled actions.
    let (_, secret_b) = state.enroll_node("node-e1d-stale", "E1D Stale").unwrap();
    let old = now_ms().saturating_sub(120_000);
    let stale_body = serde_json::to_value(sample_heartbeat("node-e1d-stale", old)).unwrap();
    let (status, _, text) = send(
        &app,
        signed_heartbeat_request("node-e1d-stale", &secret_b, &stale_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (_, fleet) = get_json(
        &app,
        "/api/v1/fleet",
        &bearer_token(&state, "viewer", "network", ""),
    )
    .await;
    let stale = fleet["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == "node-e1d-stale")
        .unwrap();
    assert_eq!(stale["stale"], true);
    assert_eq!(stale["status"], "stale");
    assert_eq!(stale["stale_reason"], "node_unreachable");
    assert_eq!(stale["actions_disabled"], true);
    assert!(stale["age_ms"].as_u64().unwrap() >= 120_000);

    // Persisted last snapshot survives panel restart.
    drop(app);
    drop(state);
    let state2 = AppState::new(test_config(&dir, true), "test-build").unwrap();
    let fleet2 = state2.fleet_nodes();
    let persisted = fleet2
        .iter()
        .find(|n| n.node_id == "node-e1d-stale")
        .expect("persisted node heartbeat survives restart");
    assert!(persisted.stale);
    assert_eq!(persisted.cpu_pct, Some(12.5));
    assert_eq!(
        persisted.systemd_units[0].unit,
        "sunrise-node-agent.service"
    );
}

#[tokio::test]
async fn e1d_cross_node_scope_isolation() {
    let (_dir, state) = fixture_state("e1d-scope");
    let app = router(state.clone());
    let node_admin = bearer_token(&state, "admin", "node", "pc-fixe");
    let network_admin = bearer_token(&state, "admin", "network", "");

    let (status, fleet) = get_json(&app, "/api/v1/fleet", &node_admin).await;
    assert_eq!(status, StatusCode::OK);
    let ids: HashSet<&str> = fleet["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["node_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains("pc-fixe"));
    assert!(!ids.contains("node-eu-1"));
    let server_ids: HashSet<&str> = fleet["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["server_id"].as_str().unwrap())
        .collect();
    assert!(server_ids.contains("smp-main"));
    assert!(!server_ids.contains("events"));

    let (status, body) = get_json(&app, "/api/v1/flight", &node_admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["node_id"] != "node-eu-1")
    );

    let (status, _, _) = send(&app, get_with_bearer("/nodes/node-eu-1", &node_admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(&app, get_with_bearer("/servers/events", &node_admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, fleet_all) = get_json(&app, "/api/v1/fleet", &network_admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fleet_all["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["node_id"] == "node-eu-1")
    );
}

#[tokio::test]
async fn e1d_proxy_control_room_typed_operations_no_yaml_writes() {
    let (_dir, state) = fixture_state("e1d-proxy");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let viewer = bearer_token(&state, "viewer", "network", "");
    let node_admin = bearer_token(&state, "admin", "node", "pc-fixe");

    // Plant a proxy YAML/config file to prove mutations never rewrite files.
    let yaml_path = state.server_data_root().join("velocity.toml");
    let yaml_before = b"config-version = \"2.7\"\nbind = \"0.0.0.0:25577\"\n";
    std::fs::write(&yaml_path, yaml_before).unwrap();

    let proxy_target = json!({"kind": "proxy", "proxy_id": "proxy-main"});
    let add = action_body(
        "proxy.panel",
        "add_backend",
        "proxy_backend_add",
        proxy_target.clone(),
        1,
        "idem-e1d-proxy-add-1",
        "Add lobby backend for new region",
        json!({
            "kind": "proxy_backend_add",
            "proxy_id": "proxy-main",
            "backend_id": "lobby",
            "address": "10.64.0.40:25565",
            "server_id": "smp-main",
            "weight": 2
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, add).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["new_revision"], 2);
    assert!(
        res["result"]["proxy"]["backends"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["backend_id"] == "lobby")
    );
    let audit_id = res["audit_event_id"].as_str().unwrap().to_string();
    assert!(state.store.get_audit(&audit_id).is_some());

    // Duplicate backend rejected.
    let dup = action_body(
        "proxy.panel",
        "add_backend",
        "proxy_backend_add",
        proxy_target.clone(),
        2,
        "idem-e1d-proxy-add-2",
        "Duplicate add must be rejected",
        json!({
            "kind": "proxy_backend_add",
            "proxy_id": "proxy-main",
            "backend_id": "lobby",
            "address": "10.64.0.41:25565"
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, dup).await;
    assert_eq!(status, StatusCode::CONFLICT, "{res}");
    assert_eq!(res["code"], "conflict");

    // Viewer cannot drain; missing reason rejected; Admin with reason can drain with countdown.
    let drain = |rev: u64, idem: &str, reason: &str| {
        action_body(
            "proxy.panel",
            "drain_backend",
            "proxy_backend_drain",
            proxy_target.clone(),
            rev,
            idem,
            reason,
            json!({
                "kind": "proxy_backend_drain",
                "proxy_id": "proxy-main",
                "backend_id": "smp-main",
                "countdown_secs": 15
            }),
        )
    };
    let (status, _) = send_action(
        &app,
        &state,
        &viewer,
        drain(2, "idem-e1d-drain-v", "Viewer drain"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, res) = send_action(&app, &state, &admin, drain(2, "idem-e1d-drain-nr", "")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{res}");
    assert_eq!(res["code"], "reason_required");
    let (status, res) = send_action(
        &app,
        &state,
        &admin,
        drain(2, "idem-e1d-drain-1", "Drain smp-main for maintenance"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["new_revision"], 3);
    assert_eq!(res["result"]["countdown_secs"], 15);
    assert_eq!(res["result"]["draining"], true);
    assert_eq!(res["result"]["players_to_transfer"], 2);
    assert!(res["result"]["remaining_secs"].as_u64().is_some());

    // Proxy API + SSR reflect draining state.
    let (status, proxy_json) = get_json(&app, "/api/v1/proxy", &admin).await;
    assert_eq!(status, StatusCode::OK);
    let p = &proxy_json["proxies"][0];
    assert_eq!(p["revision"], 3);
    let smp = p["backends"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["backend_id"] == "smp-main")
        .unwrap();
    assert_eq!(smp["draining"], true);
    let (status, _, html) = send(&app, get_with_bearer("/proxy", &admin)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Proxy Control Room"));
    assert!(html.contains("smp-main"));
    assert!(html.contains("draining"));

    // Undrain -> forced hosts -> motd -> cap -> maintenance chain.
    let mut rev = 3u64;
    let undrain = action_body(
        "proxy.panel",
        "undrain_backend",
        "proxy_backend_undrain",
        proxy_target.clone(),
        rev,
        "idem-e1d-undrain-1",
        "Drain completed, restore backend",
        json!({"kind": "proxy_backend_undrain", "proxy_id": "proxy-main", "backend_id": "smp-main"}),
    );
    let (status, res) = send_action(&app, &state, &admin, undrain).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(rev, 4);

    let forced = action_body(
        "proxy.panel",
        "set_forced_hosts",
        "proxy_forced_hosts_set",
        proxy_target.clone(),
        rev,
        "idem-e1d-forced-1",
        "Route lobby host to lobby backend",
        json!({
            "kind": "proxy_forced_hosts_set",
            "proxy_id": "proxy-main",
            "forced_hosts": [{"host": "lobby.example.ts.net", "backend_id": "lobby"}]
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, forced).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(
        res["result"]["forced_hosts"][0]["host"],
        "lobby.example.ts.net"
    );

    let motd = action_body(
        "proxy.panel",
        "set_motd",
        "proxy_motd_set",
        proxy_target.clone(),
        rev,
        "idem-e1d-motd-1",
        "Update network MOTD",
        json!({"kind": "proxy_motd_set", "proxy_id": "proxy-main", "motd": "Sunrise E1D maintenance window"}),
    );
    let (status, res) = send_action(&app, &state, &admin, motd).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(res["result"]["motd"], "Sunrise E1D maintenance window");

    let cap = action_body(
        "proxy.panel",
        "set_cap",
        "proxy_cap_set",
        proxy_target.clone(),
        rev,
        "idem-e1d-cap-1",
        "Reduce network player cap",
        json!({"kind": "proxy_cap_set", "proxy_id": "proxy-main", "max_players": 150}),
    );
    let (status, res) = send_action(&app, &state, &admin, cap).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(res["result"]["player_cap"], 150);

    let maint = action_body(
        "proxy.panel",
        "set_maintenance",
        "proxy_maintenance_set",
        proxy_target.clone(),
        rev,
        "idem-e1d-maint-1",
        "Enable maintenance fallback",
        json!({
            "kind": "proxy_maintenance_set",
            "proxy_id": "proxy-main",
            "enabled": true,
            "message": "Back shortly"
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, maint).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(res["result"]["maintenance"], true);
    assert_eq!(res["result"]["maintenance_message"], "Back shortly");

    // Destructive remove requires step-up + reason; missing step-up fails closed.
    let remove = action_body(
        "proxy.panel",
        "remove_backend",
        "proxy_backend_remove",
        proxy_target.clone(),
        rev,
        "idem-e1d-remove-1",
        "Remove lobby backend after migration",
        json!({"kind": "proxy_backend_remove", "proxy_id": "proxy-main", "backend_id": "lobby"}),
    );
    let (status, res) = post(
        &app,
        "/api/v1/panels/proxy.panel/actions/remove_backend",
        &remove,
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{res}");
    assert_eq!(res["code"], "step_up_required");
    let (status, res) = send_action(&app, &state, &admin, remove).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(res["result"]["backend_id"], "lobby");

    // Transfer is step-up + reason gated and targets a valid backend only.
    let bad_transfer = action_body(
        "proxy.panel",
        "transfer_player",
        "proxy_transfer_player",
        proxy_target.clone(),
        rev,
        "idem-e1d-transfer-bad",
        "Transfer player to real backend",
        json!({
            "kind": "proxy_transfer_player",
            "proxy_id": "proxy-main",
            "player_id": "018f9f64-4e7a-7c1a-9f0d-111111111111",
            "to_backend": "ghost"
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, bad_transfer).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{res}");
    let transfer = action_body(
        "proxy.panel",
        "transfer_player",
        "proxy_transfer_player",
        proxy_target.clone(),
        rev,
        "idem-e1d-transfer-1",
        "Move player to events backend",
        json!({
            "kind": "proxy_transfer_player",
            "proxy_id": "proxy-main",
            "player_id": "018f9f64-4e7a-7c1a-9f0d-111111111111",
            "from_backend": "smp-main",
            "to_backend": "events"
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, transfer).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    assert_eq!(res["result"]["to_backend"], "events");
    assert_eq!(res["result"]["transfer"]["status"], "transferred");

    // Stale revision rejected with 409 and no partial apply.
    let stale = action_body(
        "proxy.panel",
        "add_backend",
        "proxy_backend_add",
        proxy_target.clone(),
        1,
        "idem-e1d-stale-1",
        "Stale add must fail",
        json!({
            "kind": "proxy_backend_add",
            "proxy_id": "proxy-main",
            "backend_id": "stale-backend",
            "address": "10.64.0.99:25565"
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, stale).await;
    assert_eq!(status, StatusCode::CONFLICT, "{res}");
    assert_eq!(res["code"], "stale_revision");
    assert_eq!(res["current_revision"], rev);
    let (_, proxy_json) = get_json(&app, "/api/v1/proxy", &admin).await;
    assert!(
        proxy_json["proxies"][0]["backends"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["backend_id"] != "stale-backend")
    );

    // Scoped node admin cannot read or mutate proxy state.
    let (_, scoped_proxy) = get_json(&app, "/api/v1/proxy", &node_admin).await;
    assert!(scoped_proxy["proxies"].as_array().unwrap().is_empty());
    let forbidden = action_body(
        "proxy.panel",
        "set_motd",
        "proxy_motd_set",
        proxy_target,
        rev,
        "idem-e1d-scoped-deny",
        "Node scoped admin must be denied",
        json!({"kind": "proxy_motd_set", "proxy_id": "proxy-main", "motd": "Nope"}),
    );
    let (status, _) = send_action(&app, &state, &node_admin, forbidden).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Audit chain verifies and includes proxy actions.
    assert!(state.store.verify_audit_chain().is_ok());
    let events = state.store.list_audit(100, None);
    assert!(events.iter().any(|e| e.action_kind == "proxy_backend_add"));
    assert!(
        events
            .iter()
            .any(|e| e.action_kind == "proxy_backend_drain")
    );
    assert!(
        events
            .iter()
            .any(|e| e.action_kind == "proxy_transfer_player")
    );

    // No YAML/config file was rewritten.
    let yaml_after = std::fs::read(&yaml_path).unwrap();
    assert_eq!(yaml_before.as_slice(), yaml_after.as_slice());
}

#[tokio::test]
async fn e1d_rolling_restart_invariant_pause_abort_and_health_failure() {
    let (_dir, state) = fixture_state("e1d-rolling");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let panel_target = json!({"kind": "panel"});

    let start = action_body(
        "restarts.panel",
        "start",
        "rolling_restart_start",
        panel_target.clone(),
        1,
        "idem-e1d-rr-start-1",
        "Roll out new server build across group",
        json!({
            "kind": "rolling_restart_start",
            "group_id": "smp-group",
            "server_ids": ["smp-main", "events", "creative"],
            "drain_countdown_secs": 5,
            "health_timeout_secs": 2
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, start).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let run_id = res["result"]["run_id"].as_str().unwrap().to_string();
    let mut rev = res["new_revision"].as_u64().unwrap();
    let run = state.rolling_run(&run_id).unwrap();
    assert_eq!(run.current_step, "drain");
    assert_eq!(run.current_server(), Some("smp-main"));

    // Duplicate start for same group rejected.
    let dup = action_body(
        "restarts.panel",
        "start",
        "rolling_restart_start",
        panel_target.clone(),
        rev,
        "idem-e1d-rr-start-dup",
        "Duplicate start must be rejected",
        json!({
            "kind": "rolling_restart_start",
            "group_id": "smp-group",
            "server_ids": ["smp-main"]
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, dup).await;
    assert_eq!(status, StatusCode::CONFLICT, "{res}");

    // Pause halts advancement between safe steps; resume continues.
    let pause = action_body(
        "restarts.panel",
        "pause",
        "rolling_restart_pause",
        panel_target.clone(),
        rev,
        "idem-e1d-rr-pause-1",
        "Pause rollout while investigating latency",
        json!({"kind": "rolling_restart_pause", "run_id": run_id}),
    );
    let (status, res) = send_action(&app, &state, &admin, pause).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    let before_pause_advance = state.rolling_run(&run_id).unwrap().transitions.len();
    let paused = state.advance_rolling_run(&run_id).unwrap();
    assert_eq!(paused.status, "paused");
    assert_eq!(paused.transitions.len(), before_pause_advance);

    let resume = action_body(
        "restarts.panel",
        "resume",
        "rolling_restart_resume",
        panel_target.clone(),
        rev,
        "idem-e1d-rr-resume-1",
        "Latency recovered, resume rollout",
        json!({"kind": "rolling_restart_resume", "run_id": run_id}),
    );
    let (status, res) = send_action(&app, &state, &admin, resume).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    rev = res["new_revision"].as_u64().unwrap();
    let _ = rev;

    // Advance through all steps; verify order and maxUnavailable=1 sampled each step.
    let expected_steps = ["drain", "save", "stop", "start", "health_probe"];
    let mut sampled_down = 0usize;
    for _ in 0..15 {
        let r = state.advance_rolling_run(&run_id).unwrap();
        if let Some(down) = &r.down_server {
            sampled_down += 1;
            assert_eq!(Some(down.as_str()), r.current_server());
        }
    }
    let done = state.rolling_run(&run_id).unwrap();
    assert_eq!(done.status, "completed");
    assert_eq!(done.current_step, "done");
    assert_eq!(done.transitions.len(), 15);
    for (i, sid) in done.server_ids.iter().enumerate() {
        for (j, step) in expected_steps.iter().enumerate() {
            let tr = &done.transitions[i * 5 + j];
            assert_eq!(&tr.server_id, sid);
            assert_eq!(&tr.step, *step);
            assert_eq!(tr.status, "completed");
        }
    }
    assert!(sampled_down >= 1);

    // Health probe failure aborts remaining servers and flags the failed server.
    state.set_rolling_probe("smp-main", Some("timeout"));
    let start_abort = action_body(
        "restarts.panel",
        "start",
        "rolling_restart_start",
        panel_target.clone(),
        1,
        "idem-e1d-rr-abort-start",
        "Rollout that fails health check",
        json!({
            "kind": "rolling_restart_start",
            "group_id": "abort-group",
            "server_ids": ["smp-main", "events"],
            "health_timeout_secs": 2
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, start_abort).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let abort_run_id = res["result"]["run_id"].as_str().unwrap().to_string();
    for _ in 0..5 {
        state.advance_rolling_run(&abort_run_id).unwrap();
    }
    let aborted = state.rolling_run(&abort_run_id).unwrap();
    assert_eq!(aborted.status, "aborted");
    assert_eq!(aborted.failed_server.as_deref(), Some("smp-main"));
    assert!(
        aborted
            .last_error
            .as_deref()
            .unwrap()
            .contains("health probe failed")
    );
    assert!(
        aborted
            .transitions
            .iter()
            .all(|t| t.server_id == "smp-main")
    );
    assert_eq!(aborted.transitions.len(), 5);
    let unchanged = state.advance_rolling_run(&abort_run_id).unwrap();
    assert_eq!(unchanged.status, "aborted");
    state.set_rolling_probe("smp-main", None);

    // Abort during down window returns to safe steady state (no server left down).
    let start_safe = action_body(
        "restarts.panel",
        "start",
        "rolling_restart_start",
        panel_target.clone(),
        1,
        "idem-e1d-rr-safe-start",
        "Rollout to abort mid-flight",
        json!({
            "kind": "rolling_restart_start",
            "group_id": "safe-group",
            "server_ids": ["smp-main"]
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, start_safe).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let safe_id = res["result"]["run_id"].as_str().unwrap().to_string();
    for _ in 0..3 {
        state.advance_rolling_run(&safe_id).unwrap();
    }
    let mid = state.rolling_run(&safe_id).unwrap();
    assert_eq!(mid.down_server.as_deref(), Some("smp-main"));
    let abort = action_body(
        "restarts.panel",
        "abort",
        "rolling_restart_abort",
        panel_target,
        mid.revision,
        "idem-e1d-rr-safe-abort",
        "Abort rollout and restore steady state",
        json!({"kind": "rolling_restart_abort", "run_id": safe_id}),
    );
    let (status, res) = send_action(&app, &state, &admin, abort).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let safe = state.rolling_run(&safe_id).unwrap();
    assert_eq!(safe.status, "aborted");
    assert!(safe.down_server.is_none());

    // Every transition is audited on the hash chain.
    let events = state.store.list_audit(500, None);
    assert!(
        events
            .iter()
            .filter(|e| e.action_kind == "rolling_restart_transition")
            .count()
            >= 15
    );
    assert!(state.store.verify_audit_chain().is_ok());
}

#[tokio::test]
async fn e1d_rolling_restart_resumes_from_sqlite_after_panel_restart() {
    let (dir, state) = fixture_state("e1d-rolling-resume");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let start = action_body(
        "restarts.panel",
        "start",
        "rolling_restart_start",
        json!({"kind": "panel"}),
        1,
        "idem-e1d-rr-resume-start",
        "Rollout that resumes after panel restart",
        json!({
            "kind": "rolling_restart_start",
            "group_id": "resume-group",
            "server_ids": ["smp-main", "events"]
        }),
    );
    let (status, res) = send_action(&app, &state, &admin, start).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let run_id = res["result"]["run_id"].as_str().unwrap().to_string();
    // Advance one step (drain completed -> save), then simulate panel restart.
    let after_one = state.advance_rolling_run(&run_id).unwrap();
    assert_eq!(after_one.current_step, "save");
    drop(app);
    drop(state);

    let state2 = AppState::new(test_config(&dir, true), "test-build").unwrap();
    let loaded = state2.rolling_run(&run_id).expect("persisted run loaded");
    assert_eq!(loaded.status, "running");
    assert_eq!(loaded.current_step, "save");
    assert_eq!(loaded.server_ids, vec!["smp-main", "events"]);
    for _ in 0..9 {
        state2.advance_rolling_run(&run_id).unwrap();
    }
    let completed = state2.rolling_run(&run_id).unwrap();
    assert_eq!(completed.status, "completed");
    assert_eq!(completed.transitions.len(), 10);
    assert!(state2.store.verify_audit_chain().is_ok());
}
