mod common;

use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{Request, StatusCode};
use common::{fixture_state, request, router, send};
use sunrise_panel::state::AppState;

fn bearer(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("h1", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn get_with_bearer(uri: &str, token: &str) -> Request<Body> {
    let mut req = request("GET", uri);
    req.headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    req
}

async fn get(app: &axum::Router, uri: &str, token: &str) -> (StatusCode, String) {
    let (status, _, body) = send(app, get_with_bearer(uri, token)).await;
    (status, body)
}

fn assert_no_blank_tbody(html: &str) {
    let mut rest = html;
    while let Some(start) = rest.find("<tbody>") {
        let after = &rest[start + "<tbody>".len()..];
        let Some(end) = after.find("</tbody>") else {
            panic!("unclosed tbody");
        };
        let inner = after[..end].trim();
        assert!(!inner.is_empty(), "blank tbody in page");
        rest = &after[end + "</tbody>".len()..];
    }
}

#[tokio::test]
async fn h1_dawn_theme_assets_and_responsive_nav_css() {
    let (_dir, state) = fixture_state("h1-theme");
    let app = router(state);
    let (status, _, css) = send(&app, request("GET", "/static/app.css")).await;
    assert_eq!(status, StatusCode::OK);
    for needle in [
        "#0f1221",
        "#171b2e",
        "#232945",
        "#f97316",
        "#fbbf24",
        "Inter",
        "button",
        ".btn-primary",
        ".btn-secondary",
        ".btn-danger",
        "input",
        "select",
        "textarea",
        ".form-grid",
        ".tabs",
        ".server-subnav",
        ".empty-state",
        ".toast",
        ".badge",
        "max-width: 1023px",
        ".mobile-nav",
    ] {
        assert!(css.contains(needle), "app.css missing {needle}");
    }
    let (status, _, icon) = send(&app, request("GET", "/static/icon.svg")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(icon.contains("#0f1221"));
    assert!(icon.contains("#f97316"));
    assert!(icon.contains("#fbbf24"));
    let (status, _, js) = send(&app, request("GET", "/static/app.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(js.contains("data-server-switcher"));
    assert!(!js.contains("innerHTML"));
}

#[tokio::test]
async fn h1_grouped_nav_index_pages_and_active_state() {
    let (_dir, state) = fixture_state("h1-nav");
    let app = router(state.clone());
    let viewer = bearer(&state, "viewer", "network", "");
    let helper = bearer(&state, "helper", "network", "");

    let (status, body) = get(&app, "/", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    for group in ["Overview", "Servers", "Nodes", "Moderation", "Operations"] {
        assert!(
            body.contains(&format!("nav-group-label\">{group}</h2>")),
            "missing nav group {group}"
        );
    }
    assert!(body.contains("Role: Viewer"));
    assert!(body.contains("Scope: network"));
    assert!(!body.contains("E1a"));
    assert!(!body.contains("zero mutating routes"));
    assert!(
        !body.contains("href=\"/audit\""),
        "viewer must not see audit nav link"
    );
    let (status, helper_body) = get(&app, "/", &helper).await;
    assert_eq!(status, StatusCode::OK);
    for group in ["Overview", "Servers", "Nodes", "Moderation", "Operations"] {
        assert!(
            helper_body.contains(&format!("nav-group-label\">{group}</h2>")),
            "missing nav group {group}"
        );
    }
    let (status, audit_body) = get(&app, "/audit", &viewer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!audit_body.contains("role count / audit timeline"));

    // Index pages list the fleet and are permission/scope filtered.
    let (status, servers) = get(&app, "/servers", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    assert!(servers.contains("SMP Main"));
    assert!(servers.contains("Events"));
    assert!(servers.contains("/servers/smp-main"));
    let (status, nodes) = get(&app, "/nodes", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    assert!(nodes.contains("pc-fixe"));
    assert!(nodes.contains("node-eu-1"));
    assert!(nodes.contains("/nodes/pc-fixe"));

    let viewer_smp = bearer(&state, "viewer", "server", "smp-main");
    let (status, scoped_servers) = get(&app, "/servers", &viewer_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(scoped_servers.contains("SMP Main"));
    assert!(!scoped_servers.contains("/servers/events"));
    assert!(!scoped_servers.contains("Events"));
    let (status, _) = get(&app, "/nodes", &viewer_smp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&app, "/servers/events", &viewer_smp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Economy and Staff highlight their own nav entries, never Reports.
    for (path, key) in [("/economy", "economy"), ("/staff", "staff")] {
        let (status, html) = get(&app, path, &helper).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(
            html.contains(&format!("class=\"nav-link is-active\" href=\"{path}\"")),
            "{path} not active"
        );
        let reports_active = "class=\"nav-link is-active\" href=\"/reports\"";
        assert!(!html.contains(reports_active), "{path} highlights Reports");
        assert!(
            html.contains(&format!("nav-link is-active\" href=\"/{key}\""))
                || html.contains(&format!("is-active\" href=\"{path}\""))
        );
    }
}

#[tokio::test]
async fn h1_server_switcher_subnav_and_fail_closed_scope() {
    let (_dir, state) = fixture_state("h1-server-nav");
    let app = router(state.clone());
    let owner = bearer(&state, "owner", "network", "");
    let admin_smp = bearer(&state, "admin", "server", "smp-main");
    let admin_events = bearer(&state, "admin", "server", "events");
    let viewer_smp = bearer(&state, "viewer", "server", "smp-main");

    let (status, overview) = get(&app, "/servers/smp-main", &owner).await;
    assert_eq!(status, StatusCode::OK);
    assert!(overview.contains("class=\"server-switcher\""));
    assert!(overview.contains("data-server-switcher"));
    assert!(overview.contains("aria-label=\"Switch server\""));
    assert!(overview.contains("class=\"server-subnav\""));
    for label in [
        "Overview",
        "Console",
        "Mods",
        "Datapacks",
        "Resource Packs",
        "Config",
        "Permissions",
        "Files",
        "Backups",
    ] {
        assert!(
            overview.contains(&format!(">{label}</a>")),
            "missing tab {label}"
        );
    }
    for (tab, href) in [
        ("console", "/servers/smp-main/console"),
        ("mods", "/servers/smp-main/mods"),
        ("datapacks", "/servers/smp-main/datapacks"),
        ("resource-packs", "/servers/smp-main/resource-packs"),
        ("config", "/servers/smp-main/config"),
        ("permissions", "/servers/smp-main/permissions"),
        ("files", "/servers/smp-main/files"),
        ("backups", "/servers/smp-main/backups"),
    ] {
        let (status, body) = get(&app, href, &owner).await;
        assert_eq!(status, StatusCode::OK, "{href}");
        assert!(
            body.contains("class=\"server-subnav\""),
            "{href} missing subnav"
        );
        assert!(
            body.contains("data-server-switcher"),
            "{href} missing switcher"
        );
        assert!(
            body.contains(&format!("class=\"nav-link is-active\" href=\"{href}\"")),
            "{href} tab {tab} not active"
        );
    }

    // Viewer scoped to smp-main only sees authorized tabs and cannot reach events or admin tabs.
    let (status, viewer_page) = get(&app, "/servers/smp-main", &viewer_smp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(viewer_page.contains(">Overview</a>"));
    assert!(viewer_page.contains(">Console</a>"));
    assert!(viewer_page.contains(">Mods</a>"));
    assert!(!viewer_page.contains(">Config</a>"));
    assert!(!viewer_page.contains(">Permissions</a>"));
    assert!(!viewer_page.contains(">Files</a>"));
    assert!(!viewer_page.contains(">Backups</a>"));
    assert!(!viewer_page.contains(">Datapacks</a>"));
    assert!(!viewer_page.contains(">Resource Packs</a>"));
    for path in [
        "/servers/events",
        "/servers/events/console",
        "/servers/events/config",
        "/servers/events/permissions",
        "/servers/events/files",
        "/servers/events/backups",
        "/servers/events/mods",
        "/servers/events/datapacks",
        "/servers/events/resource-packs",
        "/servers/smp-main/config",
        "/servers/smp-main/permissions",
        "/servers/smp-main/files",
        "/servers/smp-main/backups",
        "/servers/smp-main/datapacks",
        "/servers/smp-main/resource-packs",
        "/api/v1/servers/events/metrics",
        "/api/v1/servers/events/logs",
        "/api/v1/servers/smp-main/config",
        "/api/v1/servers/smp-main/permissions",
        "/api/v1/servers/smp-main/datapacks",
        "/api/v1/servers/smp-main/resource-packs",
    ] {
        let (status, _) = get(&app, path, &viewer_smp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer_smp {path}");
    }

    // Server-scoped admin is denied on the other server's routes (direct URL/IDOR).
    for path in [
        "/servers/events",
        "/servers/events/console",
        "/servers/events/config",
        "/servers/events/permissions",
        "/servers/events/files",
        "/servers/events/backups",
        "/servers/events/mods",
        "/servers/events/datapacks",
        "/servers/events/resource-packs",
        "/api/v1/servers/events/metrics",
        "/api/v1/servers/events/config",
        "/api/v1/servers/events/permissions",
    ] {
        let (status, _) = get(&app, path, &admin_smp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "admin_smp {path}");
    }
    for path in [
        "/servers/smp-main",
        "/servers/smp-main/config",
        "/servers/smp-main/permissions",
        "/servers/smp-main/files",
        "/servers/smp-main/backups",
        "/api/v1/servers/smp-main/config",
        "/api/v1/servers/smp-main/permissions",
    ] {
        let (status, _) = get(&app, path, &admin_events).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "admin_events {path}");
    }
    // Viewer lacks global moderation/ops routes.
    let viewer = bearer(&state, "viewer", "network", "");
    for path in [
        "/audit",
        "/api/v1/audit",
        "/economy",
        "/staff",
        "/reports",
        "/anticheat",
        "/appeals",
        "/liveops",
        "/permissions",
        "/files",
    ] {
        let (status, _) = get(&app, path, &viewer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer {path}");
    }
}

#[tokio::test]
async fn h1_anticheat_timestamps_doctor_scope_and_empty_states() {
    let (_dir, state) = fixture_state("h1-ui-fixes");
    let app = router(state.clone());
    let owner = bearer(&state, "owner", "network", "");
    let helper = bearer(&state, "helper", "network", "");

    let (status, anticheat) = get(&app, "/anticheat", &helper).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!anticheat.contains(" min → "), "raw epoch minutes leaked");
    assert!(!anticheat.contains("29974804"));
    assert!(anticheat.contains("UTC"));
    assert!(anticheat.contains("Server thread watchdog stall") || anticheat.contains("Anti-Cheat"));

    // Server Doctor incidents are scoped per server, not duplicated globally on every server.
    let (status, smp) = get(&app, "/servers/smp-main", &owner).await;
    assert_eq!(status, StatusCode::OK);
    assert!(smp.contains("Server thread watchdog stall"));
    assert!(!smp.contains("oom-kill: Killed process"));
    let (status, events) = get(&app, "/servers/events", &owner).await;
    assert_eq!(status, StatusCode::OK);
    assert!(events.contains("oom-kill: Killed process"));
    assert!(!events.contains("Server thread watchdog stall"));

    // Empty-state rows on tables with no rows.
    let (status, backups) = get(&app, "/servers/smp-main/backups", &owner).await;
    assert_eq!(status, StatusCode::OK);
    assert!(backups.contains("No backups recorded"));

    for path in [
        "/",
        "/servers",
        "/nodes",
        "/servers/smp-main",
        "/servers/smp-main/console",
        "/servers/smp-main/mods",
        "/servers/smp-main/datapacks",
        "/servers/smp-main/resource-packs",
        "/servers/smp-main/config",
        "/servers/smp-main/permissions",
        "/servers/smp-main/files",
        "/servers/smp-main/backups",
        "/servers/smp-main/chunks/3/-2",
        "/audit",
        "/plugins",
        "/reports",
        "/anticheat",
        "/economy",
        "/staff",
        "/appeals",
        "/liveops",
        "/proxy",
        "/restarts",
    ] {
        let (status, body) = get(&app, path, &owner).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_no_blank_tbody(&body);
        assert!(!body.contains("E1a"), "{path} contains E1a jargon");
        assert!(
            !body.contains("zero mutating routes"),
            "{path} contains stale footer copy"
        );
        assert!(body.contains("Role: Owner"), "{path} missing runtime role");
        assert!(
            body.contains("Scope: network"),
            "{path} missing runtime scope"
        );
    }
}
