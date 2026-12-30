mod common;

use axum::http::{HeaderValue, StatusCode, header::AUTHORIZATION};
use common::{fixture_state, get_text, request, router, send};
use sunrise_panel::routes::{CSP, ROUTE_TABLE, mutation_surface_closed};

#[tokio::test]
async fn e1a_route_inventory_read_only() {
    assert_eq!(mutation_surface_closed(), "read_only_mode");
    assert!(!ROUTE_TABLE.is_empty());
    for (method, path) in ROUTE_TABLE {
        assert!(
            *method == "GET" || *method == "HEAD",
            "mutation route leaked into inventory: {method} {path}"
        );
        assert!(
            !path.contains("login"),
            "login mutation route must not exist: {path}"
        );
        assert!(
            !path.contains("action"),
            "action route must not exist: {path}"
        );
        for forbidden in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_ne!(*method, forbidden);
        }
    }
    // Only one method per route table entry and all are GET.
    assert!(ROUTE_TABLE.iter().all(|(m, _)| *m == "GET"));

    let (_dir, state) = fixture_state("readonly");
    state
        .store
        .upsert_plugin_snapshot(
            "smp-main",
            "sunrise-tickets",
            r#"{"plugin":"sunrise-tickets","schema_version":1,"payload":{"plugin":"sunrise-tickets","total_tickets":0,"open_tickets":0,"claimed_tickets":0,"closed_tickets":0,"urgent_tickets":0,"high_tickets":0,"normal_tickets":0,"low_tickets":0,"total_comments":0,"reopened_tickets":0,"revision":1}}"#,
        )
        .unwrap();
    let (owner_token, _) = state
        .store
        .issue_scoped_token("readonly-sweep", "owner", "network", "", 3600)
        .unwrap();
    let app = router(state);

    // Every mutating method fails closed with 405 (or 403) before auth.
    for path in [
        "/",
        "/api/v1/flight",
        "/servers/smp-main/console",
        "/audit",
        "/login",
        "/panels",
    ] {
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let (status, headers, body) = send(&app, request(method, path)).await;
            assert!(
                status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::FORBIDDEN,
                "{method} {path} returned {status}"
            );
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(headers.get("allow").unwrap(), "GET, HEAD");
            assert!(
                body.contains("read_only_mode"),
                "missing read_only_mode body: {body}"
            );
            assert_eq!(
                headers.get("x-sunrise-panel-version").unwrap(),
                sunrise_panel::VERSION
            );
            assert!(headers.get("x-sunrise-read-only").is_none());
        }
    }

    // Even unknown routes reject mutating methods rather than 404.
    let (status, _, body) = send(&app, request("POST", "/api/v1/actions/execute")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(body.contains("read_only_mode"));

    // HEAD works and has empty body.
    let (status, headers, body) = send(&app, request("HEAD", "/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("allow").unwrap(), "GET, HEAD");
    assert!(body.is_empty());

    // Every enumerated GET route is reachable and returns 200 (read-only).
    let authed_get = |path: &str| {
        let mut req = request("GET", path);
        req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {owner_token}")).unwrap(),
        );
        req
    };
    let (_, _, audit_body) = send(&app, authed_get("/api/v1/audit?limit=1")).await;
    let audit_json: serde_json::Value = serde_json::from_str(&audit_body).unwrap();
    let event_id = audit_json["events"][0]["event_id"]
        .as_str()
        .unwrap()
        .to_string();
    for (_, template) in ROUTE_TABLE {
        let path = template
            .replace("{node_id}", "pc-fixe")
            .replace("{server_id}", "smp-main")
            .replace("{player_id}", "018f9f64-4e7a-7c1a-9f0d-111111111111")
            .replace("{panel_id}", "spark.tps")
            .replace("{plugin_id}", "sunrise-tickets")
            .replace("{event_id}", &event_id)
            .replace("{id}", "0195f1f2-0000-7000-8000-0000000000a1")
            .replace("{cx}", "3")
            .replace("{cz}", "-2");
        let res = app.clone().oneshot(authed_get(&path)).await.unwrap();
        let status = res.status();
        assert_eq!(status, StatusCode::OK, "GET {path} returned {status}");
    }

    // Security headers are present and CSP is strict.
    let (_, headers, _) = get_text(&app, "/").await;
    assert_eq!(headers.get("content-security-policy").unwrap(), CSP);
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("unsafe-eval"));
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(
        headers.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(headers.get("access-control-allow-origin").is_none());
}

use tower::ServiceExt;
