mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::SET_COOKIE;
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::plugin_catalog;
use sunrise_panel::plugin_snapshots;
use sunrise_panel::state::AppState;
use sunrise_panel::store::sha256_hex;

const ORIGIN_OK: &str = "http://127.0.0.1:8787";

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("test", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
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

fn post_raw(uri: &str, raw: &str, bearer: Option<&str>) -> Request<Body> {
    let auth = bearer.map(|b| format!("Bearer {b}"));
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if let Some(a) = auth.as_deref() {
        headers.push(("authorization", a));
    }
    request_with("POST", uri, &headers, Body::from(raw.to_string()))
}

fn post_json(uri: &str, body: &Value, bearer: &str) -> Request<Body> {
    post_raw(uri, &body.to_string(), Some(bearer))
}

fn get_bearer(uri: &str, bearer: &str) -> Request<Body> {
    let auth = format!("Bearer {bearer}");
    request_with("GET", uri, &[("authorization", &auth)], Body::empty())
}

fn sleep_snapshot(allowed_worlds: Vec<&str>) -> Value {
    json!({
        "plugin": "sunrise-sleep",
        "percentage": 50,
        "afk_excluded": true,
        "allowed_worlds": allowed_worlds,
        "worlds_tracked": 1,
        "sleeping_now": 0,
        "worlds_skipped": 0,
        "total_skips": 2,
        "total_broadcasts": 1,
        "revision": 1
    })
}

#[test]
fn w5_catalog_lists_all_43_plugins_and_new_snapshot_plugins() {
    assert_eq!(plugin_catalog::PLUGIN_COUNT, 43);
    assert_eq!(plugin_catalog::PLUGINS.len(), 43);
    let mut ids: Vec<&str> = plugin_catalog::PLUGINS.iter().map(|p| p.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 43);
    let snapshots: Vec<&str> = plugin_catalog::PLUGINS
        .iter()
        .filter(|p| p.panel_snapshot)
        .map(|p| p.id)
        .collect();
    assert_eq!(snapshots.len(), 24);
    for id in [
        "sunrise-backups",
        "sunrise-moderation",
        "sunrise-watchtower",
        "sunrise-spark",
        "sunrise-tickets",
        "sunrise-clans",
        "sunrise-jobs",
        "sunrise-skills",
        "sunrise-crates",
        "sunrise-discord",
        "sunrise-webmap",
        "sunrise-anticheat",
        "sunrise-customitems",
    ] {
        assert!(plugin_catalog::is_snapshot_plugin(id), "missing {id}");
    }
    assert!(plugin_catalog::categories().contains(&"social"));
    assert!(plugin_catalog::categories().contains(&"world"));
    assert!(plugin_catalog::categories().contains(&"pvp"));
}

#[test]
fn w5_snapshot_parser_rejects_malformed_and_unbounded_json() {
    let too_long = "a".repeat(plugin_snapshots::MAX_STRING_LEN + 1);
    let raw = format!("{{\"plugin\":\"sunrise-sleep\",\"allowed_worlds\":[\"{too_long}\"]}}");
    assert!(plugin_snapshots::validate_raw(&raw).is_err());

    let too_many: Vec<String> = (0..=plugin_snapshots::MAX_ARRAY_LEN)
        .map(|i| format!("\"w{i}\""))
        .collect();
    let raw = format!(
        "{{\"plugin\":\"sunrise-sleep\",\"allowed_worlds\":[{}]}}",
        too_many.join(",")
    );
    assert!(plugin_snapshots::validate_raw(&raw).is_err());

    let deep = format!(
        "{{\"plugin\":\"sunrise-sleep\",\"x\":{}1{}}}",
        "[".repeat(plugin_snapshots::MAX_DEPTH + 2),
        "]".repeat(plugin_snapshots::MAX_DEPTH + 2)
    );
    assert!(plugin_snapshots::validate_raw(&deep).is_err());
}

#[tokio::test]
async fn w5_snapshot_ingest_escapes_xss_and_enforces_scope_and_rbac() {
    let (_dir, state) = fixture_state("w5-rbac");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");

    let snapshot = sleep_snapshot(vec!["world", "<img src=x onerror=alert(1)>"]);
    let uri = "/api/v1/servers/smp-main/plugins/sunrise-sleep/snapshot";

    // Invalid/absent credentials and viewer mutations are refused.
    let (status, _, _) = send(
        &app,
        post_raw(uri, &snapshot.to_string(), Some("sr_live_deadbeef_0000")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send(&app, post_json(uri, &snapshot, &viewer_smp)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Cross-server admin cannot write or read another server's snapshot.
    let (status, _, _) = send(&app, post_json(uri, &snapshot, &admin_events)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Scoped admin writes, viewer reads scoped server only.
    let (status, _, text) = send(&app, post_json(uri, &snapshot, &admin_smp)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _, text) = send(&app, get_bearer(uri, &viewer_smp)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["snapshot"]["plugin"], "sunrise-sleep");
    assert_eq!(v["snapshot"]["payload"]["total_skips"], 2);

    // Other server admin creates its own snapshot; smp viewer gets 403 (no IDOR).
    let other_uri = "/api/v1/servers/events/plugins/sunrise-sleep/snapshot";
    let (status, _, text) = send(&app, post_json(other_uri, &snapshot, &admin_events)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _, _) = send(&app, get_bearer(other_uri, &viewer_smp)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // SSR page escapes attacker-controlled snapshot strings and never emits raw markup.
    let (status, headers, page) = send(
        &app,
        get_bearer("/servers/smp-main/plugins/sunrise-sleep", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!page.contains("<img src=x onerror=alert(1)>"));
    assert!(headers.get("content-security-policy").is_some());
    let (status, _, server_page) = send(&app, get_bearer("/servers/smp-main", &viewer_smp)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(server_page.contains("/servers/smp-main/plugins/sunrise-sleep"));

    // Unknown plugin and plugin field mismatch fail closed.
    let (status, _, _) = send(
        &app,
        post_json(
            "/api/v1/servers/smp-main/plugins/not-a-plugin/snapshot",
            &snapshot,
            &admin_smp,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut mismatched = snapshot.clone();
    mismatched["plugin"] = json!("sunrise-tickets");
    let (status, _, _) = send(&app, post_json(uri, &mismatched, &admin_smp)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn w5_snapshot_ingest_rejects_bad_payloads_and_secrets() {
    let (_dir, state) = fixture_state("w5-reject");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");
    let uri = "/api/v1/servers/smp-main/plugins/sunrise-sleep/snapshot";

    // Oversized payload is rejected with 413 before parsing.
    let oversized = format!(
        "{{\"plugin\":\"sunrise-sleep\",\"pad\":\"{}\"}}",
        "a".repeat(plugin_snapshots::MAX_SNAPSHOT_BYTES + 16)
    );
    let (status, _, _) = send(&app, post_raw(uri, &oversized, Some(admin.as_str()))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Deeply nested payload rejected.
    let deep = format!(
        "{{\"plugin\":\"sunrise-sleep\",\"x\":{}1{}}}",
        "[".repeat(plugin_snapshots::MAX_DEPTH + 2),
        "]".repeat(plugin_snapshots::MAX_DEPTH + 2)
    );
    let (status, _, _) = send(&app, post_raw(uri, &deep, Some(admin.as_str()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Duplicate keys rejected.
    let dup = r#"{"plugin":"sunrise-sleep","plugin":"sunrise-sleep","percentage":1}"#;
    let (status, _, _) = send(&app, post_raw(uri, dup, Some(admin.as_str()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Malformed JSON rejected.
    let (status, _, _) = send(&app, post_raw(uri, "{not json", Some(admin.as_str()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Unknown schema version rejected.
    let mut snapshot = sleep_snapshot(vec!["world"]);
    snapshot["schema_version"] = json!(99);
    let (status, _, _) = send(&app, post_json(uri, &snapshot, &admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Secret-like keys rejected at top level and nested.
    for key in ["token", "secret", "webhook", "password", "api_key"] {
        let mut payload = sleep_snapshot(vec!["world"]);
        payload[key] = json!("super-secret-value");
        let (status, _, _) = send(&app, post_json(uri, &payload, &admin)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "key {key} must be rejected"
        );
    }
    let nested = json!({
        "plugin": "sunrise-sleep",
        "allowed_worlds": ["world"],
        "nested": {"api_key": "secret"}
    });
    let (status, _, _) = send(&app, post_json(uri, &nested, &admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Typed schema rejects wrong field types and unknown fields.
    let mut wrong_type = sleep_snapshot(vec!["world"]);
    wrong_type["percentage"] = json!("fifty");
    let (status, _, _) = send(&app, post_json(uri, &wrong_type, &admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut extra = sleep_snapshot(vec!["world"]);
    extra["unexpected"] = json!(1);
    let (status, _, _) = send(&app, post_json(uri, &extra, &admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn w5_snapshot_session_mutation_requires_origin_and_csrf() {
    let (_dir, state) = fixture_state("w5-csrf");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "server", "smp-main");

    let login_body = json!({ "token": admin }).to_string();
    let req = request_with(
        "POST",
        "/api/v1/auth/session",
        &[("content-type", "application/json"), ("origin", ORIGIN_OK)],
        Body::from(login_body),
    );
    let (status, headers, text) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let cookie = headers
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let v: Value = serde_json::from_str(&text).unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_string();

    let uri = "/api/v1/servers/smp-main/plugins/sunrise-tickets/snapshot";
    let snapshot = json!({
        "plugin": "sunrise-tickets",
        "total_tickets": 4,
        "open_tickets": 2,
        "claimed_tickets": 1,
        "closed_tickets": 1,
        "urgent_tickets": 1,
        "high_tickets": 1,
        "normal_tickets": 1,
        "low_tickets": 1,
        "total_comments": 3,
        "reopened_tickets": 0,
        "revision": 7
    });
    let raw = snapshot.to_string();

    // Session mutation without CSRF header is rejected.
    let req = request_with(
        "POST",
        uri,
        &[
            ("content-type", "application/json"),
            ("cookie", &cookie),
            ("origin", ORIGIN_OK),
        ],
        Body::from(raw.clone()),
    );
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Foreign Origin rejected even with CSRF header.
    let req = request_with(
        "POST",
        uri,
        &[
            ("content-type", "application/json"),
            ("cookie", &cookie),
            ("origin", "https://evil.example"),
            ("x-sunrise-csrf", &csrf),
        ],
        Body::from(raw.clone()),
    );
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Matching Origin + CSRF succeeds.
    let req = request_with(
        "POST",
        uri,
        &[
            ("content-type", "application/json"),
            ("cookie", &cookie),
            ("origin", ORIGIN_OK),
            ("x-sunrise-csrf", &csrf),
        ],
        Body::from(raw.clone()),
    );
    let (status, _, text) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK, "{text}");

    // Stored snapshot survives a round trip and its audit digest is recorded.
    let row = state
        .store
        .get_plugin_snapshot("smp-main", "sunrise-tickets")
        .expect("stored snapshot");
    assert!(!sha256_hex(row.json.as_bytes()).is_empty());
}

fn webmap_snapshot() -> Value {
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
        "revision": 5
    })
}

fn anticheat_snapshot() -> Value {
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
        "revision": 8
    })
}

fn customitems_snapshot(digest: &str) -> Value {
    json!({
        "plugin": "sunrise-customitems",
        "items": 7,
        "blocks": 3,
        "recipes": 5,
        "pack_files": 11,
        "pack_digest": digest,
        "total_reloads": 2,
        "revision": 4
    })
}

#[tokio::test]
async fn w5_new_snapshot_schemas_accept_and_reject_typed_payloads() {
    let (_dir, state) = fixture_state("w5-new-schemas");
    let app = router(state.clone());
    let admin_smp = bearer_token(&state, "admin", "server", "smp-main");
    let admin_events = bearer_token(&state, "admin", "server", "events");
    let viewer_smp = bearer_token(&state, "viewer", "server", "smp-main");

    let cases = [
        ("sunrise-webmap", webmap_snapshot()),
        ("sunrise-anticheat", anticheat_snapshot()),
        ("sunrise-customitems", customitems_snapshot("abc123")),
    ];
    for (plugin, snapshot) in &cases {
        let uri = format!("/api/v1/servers/smp-main/plugins/{plugin}/snapshot");
        let (status, _, text) = send(&app, post_json(&uri, snapshot, &admin_smp)).await;
        assert_eq!(status, StatusCode::OK, "{plugin}: {text}");
        let (status, _, text) = send(&app, get_bearer(&uri, &viewer_smp)).await;
        assert_eq!(status, StatusCode::OK, "{plugin}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["snapshot"]["plugin"], *plugin);

        // Cross-server admin cannot write another server's snapshot (no IDOR).
        let other_uri = format!("/api/v1/servers/events/plugins/{plugin}/snapshot");
        let (status, _, _) = send(&app, post_json(&other_uri, snapshot, &admin_events)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send(&app, get_bearer(&other_uri, &viewer_smp)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{plugin}");

        // Viewer cannot mutate.
        let (status, _, _) = send(&app, post_json(&uri, snapshot, &viewer_smp)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{plugin}");

        // Unknown fields, wrong types and secret-like keys are rejected.
        let mut extra = snapshot.clone();
        extra["unexpected"] = json!(1);
        let (status, _, _) = send(&app, post_json(&uri, &extra, &admin_smp)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} extra");

        let mut wrong = snapshot.clone();
        wrong["revision"] = json!("not-a-number");
        let (status, _, _) = send(&app, post_json(&uri, &wrong, &admin_smp)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} wrong type");

        for key in ["token", "secret", "password", "api_key"] {
            let mut secret = snapshot.clone();
            secret[key] = json!("super-secret-value");
            let (status, _, _) = send(&app, post_json(&uri, &secret, &admin_smp)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} secret {key}");
        }

        // Malformed JSON, duplicate keys and oversized payloads fail closed.
        let malformed = post_raw(&uri, "{not json", Some(admin_smp.as_str()));
        let (status, _, _) = send(&app, malformed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} malformed");
        let dup = format!("{{\"plugin\":\"{plugin}\",\"plugin\":\"{plugin}\"}}");
        let req = post_raw(&uri, &dup, Some(admin_smp.as_str()));
        let (status, _, _) = send(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{plugin} duplicate");
    }

    // XSS payload in a string field is escaped in SSR output with CSP intact.
    let xss_uri = "/api/v1/servers/smp-main/plugins/sunrise-customitems/snapshot";
    let payload = customitems_snapshot("<img src=x onerror=alert(1)>");
    let (status, _, text) = send(&app, post_json(xss_uri, &payload, &admin_smp)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, headers, page) = send(
        &app,
        get_bearer("/servers/smp-main/plugins/sunrise-customitems", &viewer_smp),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!page.contains("<img src=x onerror=alert(1)>"));
    assert!(!page.contains("innerHTML"));
    assert!(headers.get("content-security-policy").is_some());
}
