mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::SET_COOKIE;
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::mods::PinnedCatalog;
use sunrise_panel::state::AppState;
use sunrise_panel::store::{sha256_hex, step_up_fingerprint};

const ORIGIN_OK: &str = "http://127.0.0.1:8787";

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("i2", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn token_prefix(token: &str) -> &str {
    let mut parts = token.split('_');
    parts.next();
    parts.next();
    parts.next().unwrap_or("")
}

fn request_with(method: &str, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(body).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

fn post_json_req(uri: &str, body: &Value, bearer: Option<&str>) -> Request<Body> {
    let auth = bearer.map(|b| format!("Bearer {b}"));
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if let Some(a) = auth.as_deref() {
        headers.push(("authorization", a));
    }
    request_with("POST", uri, &headers, Body::from(body.to_string()))
}

fn post_raw_req(uri: &str, raw: &str, bearer: &str) -> Request<Body> {
    let auth = format!("Bearer {bearer}");
    request_with(
        "POST",
        uri,
        &[
            ("content-type", "application/json"),
            ("authorization", &auth),
        ],
        Body::from(raw.to_string()),
    )
}

fn get_req(uri: &str, bearer: &str) -> Request<Body> {
    let auth = format!("Bearer {bearer}");
    request_with("GET", uri, &[("authorization", &auth)], Body::empty())
}

async fn get_json(app: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    let (status, _, text) = send(app, get_req(uri, bearer)).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

async fn post_action(
    app: &axum::Router,
    panel: &str,
    action: &str,
    body: &Value,
    bearer: &str,
) -> (StatusCode, Value) {
    let uri = format!("/api/v1/panels/{panel}/actions/{action}");
    let (status, _, text) = send(app, post_json_req(&uri, body, Some(bearer))).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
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

#[tokio::test]
async fn i2_pinned_catalog_api_filters_rbac_and_loaded_catalog_json() {
    let (dir, state) = fixture_state("i2-catalog");
    let app = router(state.clone());
    let viewer_net = bearer_token(&state, "viewer", "network", "");
    let viewer_events = bearer_token(&state, "viewer", "server", "events");
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");

    let (status, body) = get_json(&app, "/api/v1/plugins/catalog", &viewer_net).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["total"], 43);
    assert_eq!(body["count"], 43);
    assert!(
        body["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "sunrise-backups"
                && p["panel_snapshot"] == true
                && p["installed"] == false)
    );
    assert!(
        body["categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "social")
    );

    // Alias route serves the same pinned catalog.
    let (status, body) = get_json(&app, "/api/v1/catalog/plugins?q=spark", &viewer_net).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 1);
    assert_eq!(body["plugins"][0]["id"], "sunrise-spark");

    let (status, body) = get_json(
        &app,
        "/api/v1/plugins/catalog?category=moderation",
        &viewer_net,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<String> = body["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"sunrise-moderation".to_string()));
    assert!(ids.contains(&"sunrise-anticheat".to_string()));
    assert!(ids.contains(&"sunrise-banitem".to_string()));

    let (status, _) = get_json(&app, "/api/v1/plugins/catalog?status=bogus", &viewer_net).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Server-scoped consumers must be authorized for that exact server only.
    let (status, body) = get_json(
        &app,
        "/api/v1/plugins/catalog?server_id=smp-main",
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = get_json(
        &app,
        "/api/v1/plugins/catalog?server_id=smp-main",
        &viewer_events,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get_json(&app, "/api/v1/plugins/catalog", &admin_smp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get_json(
        &app,
        "/api/v1/plugins/catalog?server_id=missing",
        &admin_smp,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A catalog.json entry is parsed with metadata fallbacks and strict id validation.
    let catalog_path = dir.0.join("catalog.json");
    let sha = sha256_hex(b"sample");
    std::fs::write(
        &catalog_path,
        json!({
            "schema_version": 1,
            "plugins": [{
                "id": "sunrise-backups",
                "name": "Sunrise Backups",
                "category": "operations",
                "version": "0.2.0",
                "sha256": sha,
                "api": "0.2",
                "description": "custom description"
            }]
        })
        .to_string(),
    )
    .unwrap();
    state.set_mod_catalog_path(Some(&catalog_path.display().to_string()));
    let (status, body) = get_json(&app, "/api/v1/plugins/catalog", &viewer_net).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["plugins"][0]["description"], "custom description");
    assert_eq!(body["plugins"][0]["panel_snapshot"], true);
    assert!(
        body["plugins"][0]["categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "operations")
    );

    // Traversal / dot-segment ids in catalog.json are rejected before any path join.
    for bad_id in ["../evil", "..", "mod/child", ".hidden"] {
        let raw = json!({
            "schema_version": 1,
            "plugins": [{
                "id": bad_id,
                "sha256": sha,
            }]
        })
        .to_string();
        assert!(PinnedCatalog::load_from_str(&raw).is_err(), "{bad_id}");
    }
    let bad_sha = json!({
        "schema_version": 1,
        "plugins": [{
            "id": "sunrise-backups",
            "sha256": "not-a-sha"
        }]
    })
    .to_string();
    assert!(PinnedCatalog::load_from_str(&bad_sha).is_err());
}

#[tokio::test]
async fn i2_backup_pin_unpin_delete_and_csrf_rbac() {
    let (_dir, state) = fixture_state("i2-backups");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");

    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/backups",
            &json!({
                "label": "i2-backup",
                "expected_revision": 1,
                "idempotency_key": "i2-create"
            }),
            Some(&admin_smp),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let created: Value = serde_json::from_str(&text).unwrap();
    let backup_id = created["result"]["backup_id"].as_str().unwrap().to_string();
    let rev = created["new_revision"].as_u64().unwrap();
    assert_eq!(created["result"]["pinned"], Value::Null);

    let target = json!({"kind": "server", "server_id": "smp-main"});
    let pin_body = action_body(
        "backup.panel",
        "pin",
        "backup_pin",
        target.clone(),
        rev,
        "i2-pin",
        None,
        json!({"kind": "backup_pin", "server_id": "smp-main", "backup_id": backup_id}),
    );

    // Viewer and cross-server admin are denied.
    let (status, _) = post_action(&app, "backup.panel", "pin", &pin_body, &viewer_smp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = post_action(&app, "backup.panel", "pin", &pin_body, &admin_events).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Session mutation without CSRF header is rejected even for an admin.
    let login = send(
        &app,
        request_with(
            "POST",
            "/api/v1/auth/session",
            &[("content-type", "application/json"), ("origin", ORIGIN_OK)],
            Body::from(json!({"token": admin_smp}).to_string()),
        ),
    )
    .await;
    assert_eq!(login.0, StatusCode::OK, "{}", login.2);
    let cookie = login
        .1
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = serde_json::from_str::<Value>(&login.2).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let session_uri = "/api/v1/panels/backup.panel/actions/pin";
    let no_csrf = send(
        &app,
        request_with(
            "POST",
            session_uri,
            &[
                ("content-type", "application/json"),
                ("cookie", &cookie),
                ("origin", ORIGIN_OK),
            ],
            Body::from(pin_body.to_string()),
        ),
    )
    .await;
    assert_eq!(no_csrf.0, StatusCode::FORBIDDEN);
    let with_csrf = send(
        &app,
        request_with(
            "POST",
            session_uri,
            &[
                ("content-type", "application/json"),
                ("cookie", &cookie),
                ("origin", ORIGIN_OK),
                ("x-sunrise-csrf", &csrf),
            ],
            Body::from(pin_body.to_string()),
        ),
    )
    .await;
    assert_eq!(with_csrf.0, StatusCode::OK, "{}", with_csrf.2);
    let pinned_resp: Value = serde_json::from_str(&with_csrf.2).unwrap();
    assert_eq!(pinned_resp["result"]["pinned"], true);
    let rev_pin = pinned_resp["new_revision"].as_u64().unwrap();

    let (status, body) = get_json(&app, "/api/v1/servers/smp-main/backups", &admin_smp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = get_json(&app, "/api/v1/servers/smp-main/backups", &viewer_smp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let record = body["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["backup_id"] == backup_id.as_str())
        .unwrap();
    assert_eq!(record["pinned"], true);

    // Admin page exposes pin/unpin/delete controls for the pinned backup.
    let (status, _, page) = send(&app, get_req("/servers/smp-main/backups", &admin_smp)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("data-kind=\"backup_unpin\""));
    assert!(page.contains("data-kind=\"backup_restore\""));

    // Pinned backup cannot be deleted, even with a valid step-up ticket.
    let mut delete_body = action_body(
        "backup.panel",
        "delete",
        "backup_delete",
        target.clone(),
        rev_pin,
        "i2-delete-pinned",
        Some("must fail while pinned"),
        json!({"kind": "backup_delete", "server_id": "smp-main", "backup_id": backup_id}),
    );
    delete_body["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "backup_delete",
        "smp-main",
        rev_pin,
        &backup_id,
    ));
    let (status, body) =
        post_action(&app, "backup.panel", "delete", &delete_body, &admin_smp).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["message"].as_str().unwrap().contains("pinned"));

    // Unpin then delete succeeds with a fresh revision and step-up ticket.
    let unpin_body = action_body(
        "backup.panel",
        "unpin",
        "backup_unpin",
        target.clone(),
        rev_pin,
        "i2-unpin",
        None,
        json!({"kind": "backup_unpin", "server_id": "smp-main", "backup_id": backup_id}),
    );
    let (status, body) = post_action(&app, "backup.panel", "unpin", &unpin_body, &admin_smp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["pinned"], false);
    let rev_unpin = body["new_revision"].as_u64().unwrap();

    let mut delete_body = action_body(
        "backup.panel",
        "delete",
        "backup_delete",
        target,
        rev_unpin,
        "i2-delete-unpinned",
        Some("cleanup unpinned backup"),
        json!({"kind": "backup_delete", "server_id": "smp-main", "backup_id": backup_id}),
    );
    delete_body["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "backup_delete",
        "smp-main",
        rev_unpin,
        &backup_id,
    ));
    let (status, body) =
        post_action(&app, "backup.panel", "delete", &delete_body, &admin_smp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["deleted_backup_id"], backup_id.as_str());

    // Viewer lacks panel.backup.read and is refused the backups page.
    let (status, _, _) = send(&app, get_req("/servers/smp-main/backups", &viewer_smp)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn i2_key_module_snapshots_validate_escape_and_enforce_rbac() {
    let (_dir, state) = fixture_state("i2-snapshots");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");

    let cases = [
        (
            "sunrise-backups",
            json!({
                "plugin": "sunrise-backups",
                "total_backups": 2,
                "pinned_backups": 1,
                "available_backups": 1,
                "restored_backups": 1,
                "failed_backups": 0,
                "total_size_bytes": 4096,
                "last_backup_at_ms": 1700000000000u64,
                "backups": [{
                    "backup_id": "b-1",
                    "label": "<img src=x onerror=alert(1)>",
                    "created_at_ms": 1700000000000u64,
                    "size_bytes": 2048,
                    "pinned": true,
                    "status": "available",
                    "manifest_sha256": "a".repeat(64),
                    "restored_at_ms": null
                }],
                "revision": 3
            }),
        ),
        (
            "sunrise-moderation",
            json!({
                "plugin": "sunrise-moderation",
                "active_bans": 1,
                "active_mutes": 1,
                "total_bans": 4,
                "total_tempbans": 2,
                "total_mutes": 3,
                "total_warns": 5,
                "total_kicks": 1,
                "bans": [{
                    "id": "p-1",
                    "player_id": "elyra",
                    "op": "ban",
                    "duration_secs": null,
                    "created_at_ms": 1700000000000u64,
                    "expires_at_ms": null,
                    "reason": "griefing",
                    "actor_id": "staff-1"
                }],
                "mutes": [{
                    "id": "p-2",
                    "player_id": "elyra",
                    "op": "mute",
                    "duration_secs": 600,
                    "created_at_ms": 1700000000000u64,
                    "expires_at_ms": 1700000600000u64,
                    "reason": "spam",
                    "actor_id": "staff-1"
                }],
                "history": [{
                    "id": "p-3",
                    "player_id": "elyra",
                    "op": "warn",
                    "created_at_ms": 1700000000000u64,
                    "reason": "caps",
                    "actor_id": "staff-2"
                }],
                "revision": 6
            }),
        ),
        (
            "sunrise-watchtower",
            json!({
                "plugin": "sunrise-watchtower",
                "status": "degraded",
                "monitored_plugins": 43,
                "healthy_plugins": 42,
                "degraded_plugins": 1,
                "event_count": 7,
                "last_check_at_ms": 1700000000000u64,
                "health": [{
                    "plugin_id": "sunrise-spark",
                    "state": "degraded",
                    "ticks_missed": 2,
                    "last_check_at_ms": 1700000000000u64,
                    "detail": "tick budget overrun"
                }],
                "events": [{
                    "event_id": "ev-1",
                    "plugin_id": "sunrise-spark",
                    "kind": "tick_overrun",
                    "severity": "warn",
                    "message": "slow tick detected",
                    "ts_ms": 1700000000000u64,
                    "acknowledged": false
                }],
                "revision": 2
            }),
        ),
        (
            "sunrise-spark",
            json!({
                "plugin": "sunrise-spark",
                "tps": 19.8,
                "mspt_avg": 12.4,
                "mspt_p95": 21.7,
                "mspt_max": 34.2,
                "players_online": 12,
                "uptime_ms": 3600000u64,
                "profiler_running": true,
                "profiler_samples": 1200,
                "profiler_top": [{
                    "name": "entity-tick",
                    "samples": 420,
                    "share": 0.35,
                    "mspt": 4.2
                }],
                "revision": 11
            }),
        ),
        (
            "sunrise-tickets",
            json!({
                "plugin": "sunrise-tickets",
                "total_tickets": 2,
                "open_tickets": 1,
                "claimed_tickets": 0,
                "closed_tickets": 1,
                "urgent_tickets": 1,
                "high_tickets": 0,
                "normal_tickets": 1,
                "low_tickets": 0,
                "total_comments": 3,
                "reopened_tickets": 0,
                "tickets": [{
                    "id": "t-1",
                    "player_id": "elyra",
                    "subject": "help <script>alert(1)</script>",
                    "priority": "urgent",
                    "status": "open",
                    "assigned_to": "",
                    "comments": 2,
                    "created_at_ms": 1700000000000u64,
                    "updated_at_ms": 1700000010000u64
                }],
                "revision": 7
            }),
        ),
        (
            "sunrise-webmap",
            json!({
                "plugin": "sunrise-webmap",
                "worlds": 2,
                "tiles": 128,
                "dirty_tiles": 4,
                "markers": 6,
                "players_total": 3,
                "players_visible": 2,
                "total_tile_marks": 900,
                "total_dirty_flushes": 12,
                "link": "/webmap/world",
                "tile_details": [{
                    "world": "world",
                    "x": 12,
                    "z": -4,
                    "url": "/webmap/world/12/-4.png",
                    "dirty": false,
                    "updated_at_ms": 1700000000000u64
                }],
                "marker_details": [{
                    "id": "m-1",
                    "label": "Spawn",
                    "world": "world",
                    "x": 0.5,
                    "y": 64.0,
                    "z": -2.5,
                    "kind": "poi",
                    "visible": true
                }],
                "revision": 5
            }),
        ),
        (
            "sunrise-anticheat",
            json!({
                "plugin": "sunrise-anticheat",
                "monitored_players": 4,
                "total_violations": 9,
                "movement_violations": 5,
                "combat_violations": 4,
                "total_decays": 2,
                "warnings_issued": 1,
                "kicks_issued": 0,
                "bans_issued": 0,
                "alerts_enabled": true,
                "pending_alerts": 2,
                "alerts": [{
                    "alert_id": "a-1",
                    "player_id": "elyra",
                    "check": "speed",
                    "severity": "high",
                    "detail": "suspicious movement",
                    "violations": 3,
                    "created_at_ms": 1700000000000u64
                }],
                "profiles": [{
                    "player_id": "elyra",
                    "violations": 9,
                    "vl": 14.5,
                    "movements": 5,
                    "combats": 4,
                    "last_violation_at_ms": 1700000000000u64,
                    "status": "flagged"
                }],
                "revision": 8
            }),
        ),
    ];

    for (plugin, snapshot) in &cases {
        let uri = format!("/api/v1/servers/smp-main/plugins/{plugin}/snapshot");
        let (status, _, text) = send(&app, post_json_req(&uri, snapshot, Some(&admin_smp))).await;
        assert_eq!(status, StatusCode::OK, "{plugin}: {text}");
        let (status, body) = get_json(&app, &uri, &viewer_smp).await;
        assert_eq!(status, StatusCode::OK, "{plugin}: {body}");
        assert_eq!(body["snapshot"]["plugin"], *plugin);

        // Viewer cannot ingest, and cross-server admin cannot write smp-main.
        let (status, _, _) = send(&app, post_json_req(&uri, snapshot, Some(&viewer_smp))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{plugin}");
        let (status, _, _) = send(&app, post_json_req(&uri, snapshot, Some(&admin_events))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{plugin}");

        // Extra field, wrong type and secret-like keys fail closed.
        let mut extra = snapshot.clone();
        extra["unknown_field"] = json!(1);
        let (status, _, _) = send(&app, post_json_req(&uri, &extra, Some(&admin_smp))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} extra");
        let mut secret = snapshot.clone();
        secret["api_key"] = json!("leak");
        let (status, _, _) = send(&app, post_json_req(&uri, &secret, Some(&admin_smp))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} secret");
        let (status, _, _) = send(
            &app,
            post_raw_req(
                &uri,
                &format!("{{\"plugin\":\"{plugin}\",\"plugin\":\"{plugin}\"}}"),
                &admin_smp,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} duplicate");
    }

    let (status, _, text) = send(
        &app,
        post_json_req(
            "/api/v1/servers/smp-main/plugins/sunrise-spark/snapshot",
            &json!({"plugin": "sunrise-spark", "tps": "fast"}),
            Some(&admin_smp),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");

    // SSR renders rich module fields with escaping and CSP intact.
    let (status, headers, page) = send(
        &app,
        get_req("/servers/smp-main/plugins/sunrise-backups", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!page.contains("<img src=x onerror=alert(1)>"));
    assert!(page.contains("pinned"));
    assert!(headers.get("content-security-policy").is_some());

    let (status, _, page) = send(
        &app,
        get_req("/servers/smp-main/plugins/sunrise-tickets", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!page.contains("<script>alert(1)</script>"));

    let (status, _, page) = send(
        &app,
        get_req("/servers/smp-main/plugins/sunrise-spark", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("19.8"));
    assert!(page.contains("profiler_running"));

    // Server overview lists the ingested plugin snapshots.
    let (status, _, overview) = send(&app, get_req("/servers/smp-main", &viewer_smp)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(overview.contains("/servers/smp-main/plugins/sunrise-watchtower"));
    assert!(overview.contains("/servers/smp-main/plugins/sunrise-moderation"));
}

#[cfg(unix)]
#[tokio::test]
async fn i2_catalog_install_rejects_symlink_cache_artifact() {
    use std::os::unix::fs::symlink;

    let (dir, state) = fixture_state("i2-symlink-cache");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let sha = sha256_hex(b"not-a-real-smod");
    let catalog_path = dir.0.join("catalog.json");
    std::fs::write(
        &catalog_path,
        json!({
            "schema_version": 1,
            "plugins": [{
                "id": "sunrise-demo",
                "name": "Sunrise Demo",
                "version": "0.1.0",
                "sha256": sha,
                "api": "0.2"
            }]
        })
        .to_string(),
    )
    .unwrap();
    state.set_mod_catalog_path(Some(&catalog_path.display().to_string()));

    let outside = dir.0.join("outside.smod");
    std::fs::write(&outside, b"tampered").unwrap();
    let cache = dir.0.join("server/mods/cache");
    std::fs::create_dir_all(&cache).unwrap();
    symlink(&outside, cache.join(format!("{sha}.smod"))).unwrap();

    let body = action_body(
        "mods.panel",
        "install",
        "mod_install_catalog",
        json!({"kind": "server", "server_id": "smp-main"}),
        1,
        "i2-symlink-install",
        Some("attempt symlinked cache install"),
        json!({
            "kind": "mod_install_catalog",
            "server_id": "smp-main",
            "mod_id": "sunrise-demo",
            "sha256": sha
        }),
    );
    let mut body = body;
    body["step_up_token"] = json!(issue_stepup(
        &state,
        &admin_smp,
        "mod_install_catalog",
        "smp-main",
        1,
        "sunrise-demo",
    ));
    let (status, resp) = post_action(&app, "mods.panel", "install", &body, &admin_smp).await;
    assert_ne!(status, StatusCode::OK, "{resp}");
    assert!(
        resp["message"]
            .as_str()
            .unwrap_or("")
            .contains("regular file")
            || resp["message"].as_str().unwrap_or("").contains("symlink"),
        "{resp}"
    );
    assert!(state.mods_view("smp-main").installed.is_empty());

    // Wrong SHA-256 for a well-formed catalog entry is also rejected.
    let mut wrong = body.clone();
    wrong["input"]["sha256"] = json!("0".repeat(64));
    wrong["idempotency_key"] = json!("i2-wrong-sha");
    let (status, resp) = post_action(&app, "mods.panel", "install", &wrong, &admin_smp).await;
    assert_ne!(status, StatusCode::OK, "{resp}");
    assert!(state.mods_view("smp-main").installed.is_empty());
}
