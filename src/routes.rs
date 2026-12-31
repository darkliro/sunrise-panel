//! Read-only Axum router: GET/HEAD only, SSR pages, JSON API and SSE streams.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, RETRY_AFTER, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{
    AuthMethod, LOGIN_BACKOFF_BASE_MS, LOGIN_BACKOFF_MAX_MS, LOGIN_MAX_FAILURES, LOGIN_WINDOW_MS,
    Principal, STEP_UP_BACKOFF_BASE_MS, STEP_UP_BACKOFF_MAX_MS, STEP_UP_MAX_FAILURES,
    STEP_UP_WINDOW_MS, clear_session_cookie_header, cookie_secure, cookie_value, resolve_principal,
    session_cookie_header, session_cookie_name, validate_csrf_origin,
};
use crate::catalog::{self, CatalogSource};
use crate::config_form::ConfigPatch;
use crate::e1e;
use crate::files::FileJail;
use crate::host;
use crate::html;
use crate::identity::{Identity, IdentitySource};
use crate::permissions::PermissionTreePatch;
use crate::plugin_snapshots;
use crate::rbac::{Permission, PluginActionClaim, Role, Scope, TargetScope};
use crate::rollback::PreviewRequest;
use crate::state::{AppState, MAX_SSE_CONNECTIONS};
use crate::store::{
    LogRecord, MAX_STEP_UP_TTL_SECS, SESSION_ABSOLUTE_TTL_SECS, make_uuidv7, now_ms,
    step_up_fingerprint,
};
use crate::wire::{self, ActionRequest, PanelDescriptor};

pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// Enumerated read-only route inventory (HEAD is implicit on every GET).
pub const ROUTE_TABLE: &[(&str, &str)] = &[
    ("GET", "/healthz"),
    ("GET", "/"),
    ("GET", "/servers"),
    ("GET", "/nodes"),
    ("GET", "/nodes/{node_id}"),
    ("GET", "/servers/{server_id}"),
    ("GET", "/servers/{server_id}/console"),
    ("GET", "/servers/{server_id}/chunks"),
    ("GET", "/servers/{server_id}/chunks/{cx}/{cz}"),
    ("GET", "/servers/{server_id}/players/{player_id}"),
    ("GET", "/servers/{server_id}/config"),
    ("GET", "/servers/{server_id}/permissions"),
    ("GET", "/servers/{server_id}/files"),
    ("GET", "/servers/{server_id}/backups"),
    ("GET", "/permissions"),
    ("GET", "/files"),
    ("GET", "/servers/{server_id}/plugins/{plugin_id}"),
    (
        "GET",
        "/api/v1/servers/{server_id}/plugins/{plugin_id}/snapshot",
    ),
    ("GET", "/servers/{server_id}/mods"),
    ("GET", "/servers/{server_id}/datapacks"),
    ("GET", "/servers/{server_id}/resource-packs"),
    ("GET", "/servers/{server_id}/panels"),
    ("GET", "/panels"),
    ("GET", "/panels/{panel_id}"),
    ("GET", "/audit"),
    ("GET", "/audit/{event_id}"),
    ("GET", "/plugins"),
    ("GET", "/evidence/{id}"),
    ("GET", "/proxy"),
    ("GET", "/restarts"),
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/flight"),
    ("GET", "/api/v1/fleet"),
    ("GET", "/api/v1/proxy"),
    ("GET", "/api/v1/restarts"),
    ("GET", "/api/v1/panels"),
    ("GET", "/api/v1/audit"),
    ("GET", "/api/v1/servers/{server_id}/metrics"),
    ("GET", "/api/v1/servers/{server_id}/logs"),
    ("GET", "/api/v1/servers/{server_id}/logs/stream"),
    ("GET", "/api/v1/servers/{server_id}/mods"),
    ("GET", "/api/v1/plugins/catalog"),
    ("GET", "/api/v1/catalog/plugins"),
    ("GET", "/api/v1/servers/{server_id}/datapacks"),
    ("GET", "/api/v1/servers/{server_id}/resource-packs"),
    ("GET", "/api/v1/servers/{server_id}/config/properties"),
    ("GET", "/api/v1/servers/{server_id}/backups"),
    ("GET", "/api/v1/servers/{server_id}/files"),
    ("GET", "/api/v1/servers/{server_id}/files/read"),
    ("GET", "/api/v1/stream"),
    ("GET", "/manifest.webmanifest"),
    ("GET", "/sw.js"),
    ("GET", "/static/app.css"),
    ("GET", "/static/app.js"),
    ("GET", "/static/icon.svg"),
];

/// Guard code returned when the generic HTTP surface rejects non-typed mutations.
pub fn mutation_surface_closed() -> &'static str {
    "read_only_mode"
}

pub fn app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(flight_board))
        .route("/servers", get(servers_index))
        .route("/nodes", get(nodes_index))
        .route("/nodes/{node_id}", get(node_detail))
        .route("/servers/{server_id}", get(server_detail))
        .route("/servers/{server_id}/console", get(console_page))
        .route("/servers/{server_id}/chunks", get(chunks_page))
        .route(
            "/servers/{server_id}/chunks/{cx}/{cz}",
            get(chunk_report_page),
        )
        .route("/servers/{server_id}/players/{player_id}", get(player_page))
        .route("/servers/{server_id}/config", get(config_page))
        .route(
            "/servers/{server_id}/permissions",
            get(server_permissions_page),
        )
        .route("/servers/{server_id}/files", get(server_files_page))
        .route("/servers/{server_id}/backups", get(backups_page))
        .route(
            "/servers/{server_id}/plugins/{plugin_id}",
            get(plugin_snapshot_page),
        )
        .route(
            "/api/v1/servers/{server_id}/plugins/{plugin_id}/snapshot",
            get(api_plugin_snapshot_get).post(api_plugin_snapshot_ingest),
        )
        .route("/servers/{server_id}/mods", get(mods_page))
        .route("/servers/{server_id}/datapacks", get(datapacks_page))
        .route(
            "/servers/{server_id}/resource-packs",
            get(resourcepacks_page),
        )
        .route("/permissions", get(permissions_page))
        .route("/files", get(files_page))
        .route("/servers/{server_id}/panels", get(server_panels_page))
        .route("/panels", get(panels_page))
        .route("/panels/{panel_id}", get(panel_detail_page))
        .route("/audit", get(audit_page))
        .route("/audit/{event_id}", get(audit_detail_page))
        .route("/plugins", get(plugins_page))
        .route("/evidence/{id}", get(evidence_page))
        .route("/proxy", get(proxy_page))
        .route("/restarts", get(restarts_page))
        .route("/reports", get(reports_page))
        .route("/reports/{report_id}", get(report_detail_page))
        .route("/anticheat", get(anticheat_page))
        .route("/economy", get(economy_page))
        .route("/economy/cases/{case_id}", get(economy_case_page))
        .route("/staff", get(staff_page))
        .route("/appeals", get(appeals_page))
        .route("/liveops", get(liveops_page))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/flight", get(api_flight))
        .route("/api/v1/fleet", get(api_fleet))
        .route("/api/v1/proxy", get(api_proxy))
        .route("/api/v1/proxies", get(api_proxy))
        .route("/api/v1/restarts", get(api_restarts))
        .route("/api/v1/reports", get(api_reports))
        .route("/api/v1/reports/{report_id}", get(api_report_detail))
        .route("/api/v1/anticheat", get(api_anticheat))
        .route("/api/v1/economy", get(api_economy))
        .route("/api/v1/economy/cases/{case_id}", get(api_economy_case))
        .route("/api/v1/staff", get(api_staff))
        .route("/api/v1/appeals", get(api_appeals))
        .route("/api/v1/liveops", get(api_liveops))
        .route(
            "/api/v1/servers/{server_id}/players/{player_id}",
            get(api_player360),
        )
        .route("/api/v1/evidence/{id}", get(api_evidence))
        .route("/api/v1/node-agent/heartbeat", post(node_agent_heartbeat))
        .route("/api/v1/panels", get(api_panels))
        .route("/api/v1/audit", get(api_audit))
        .route("/api/v1/previews", post(preview_handler))
        .route("/api/v1/servers/{server_id}/config", get(api_config_view))
        .route(
            "/api/v1/servers/{server_id}/config/preview",
            post(api_config_preview),
        )
        .route(
            "/api/v1/servers/{server_id}/permissions",
            get(api_permissions_view),
        )
        .route(
            "/api/v1/servers/{server_id}/permissions/preview",
            post(api_permissions_preview),
        )
        .route("/api/v1/files", get(api_files_list))
        .route("/api/v1/files/read", get(api_files_read))
        .route(
            "/api/v1/servers/{server_id}/files",
            get(api_server_files_list).post(api_server_files_write),
        )
        .route(
            "/api/v1/servers/{server_id}/files/read",
            get(api_server_files_read),
        )
        .route(
            "/api/v1/servers/{server_id}/files/write",
            post(api_server_files_write),
        )
        .route(
            "/api/v1/servers/{server_id}/config/properties",
            get(api_properties_view).post(api_properties_apply),
        )
        .route(
            "/api/v1/servers/{server_id}/config/properties/preview",
            post(api_properties_preview),
        )
        .route(
            "/api/v1/servers/{server_id}/backups",
            get(api_backups_view).post(api_backups_create),
        )
        .route(
            "/api/v1/servers/{server_id}/backups/{backup_id}/preview",
            post(api_backup_preview),
        )
        .route(
            "/api/v1/panels/{panel_id}/actions/{action_id}",
            post(action_handler).layer(DefaultBodyLimit::max(96 * 1024 * 1024)),
        )
        .route(
            "/api/v1/servers/{server_id}/mods/upload",
            post(mods_upload_handler).layer(DefaultBodyLimit::max(96 * 1024 * 1024)),
        )
        .route(
            "/api/v1/servers/{server_id}/mods/report-applied",
            post(mods_report_applied),
        )
        .route(
            "/api/v1/servers/{server_id}/datapacks/upload",
            post(datapacks_upload_handler).layer(DefaultBodyLimit::max(96 * 1024 * 1024)),
        )
        .route(
            "/api/v1/servers/{server_id}/datapacks/reload",
            post(datapacks_reload_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/datapacks/runtime",
            post(datapacks_runtime_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/upload",
            post(resourcepacks_upload_handler).layer(DefaultBodyLimit::max(96 * 1024 * 1024)),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/activate",
            post(resourcepacks_activate_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/external-url",
            post(resourcepacks_external_url_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/remove",
            post(resourcepacks_remove_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/rollback",
            post(resourcepacks_rollback_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/properties/preview",
            post(resourcepacks_properties_preview_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs/{version_id}/download",
            get(resourcepacks_download_server_handler),
        )
        .route(
            "/api/v1/resource-packs/{version_id}/download",
            get(resourcepacks_download_global_handler),
        )
        .route(
            "/resource-packs/{version_id}/download",
            get(resourcepacks_download_global_handler),
        )
        .route("/api/v1/servers/{server_id}/metrics", get(api_metrics))
        .route("/api/v1/servers/{server_id}/logs", get(api_logs))
        .route(
            "/api/v1/servers/{server_id}/logs/stream",
            get(api_log_stream),
        )
        .route("/api/v1/servers/{server_id}/mods", get(api_mods_view))
        .route("/api/v1/catalog/mods", get(api_catalog_mods))
        .route("/api/v1/plugins/catalog", get(api_plugins_catalog))
        .route("/api/v1/catalog/plugins", get(api_plugins_catalog))
        .route(
            "/api/v1/catalog/icon/{project_id}",
            get(catalog_icon_handler),
        )
        .route(
            "/api/v1/servers/{server_id}/datapacks",
            get(api_datapacks_view),
        )
        .route(
            "/api/v1/servers/{server_id}/resource-packs",
            get(api_resourcepacks_view),
        )
        .route("/api/v1/stream", get(api_event_stream))
        .route("/login", get(login_page))
        .route("/api/v1/auth/session", post(auth_session_create))
        .route("/api/v1/auth/logout", post(auth_logout))
        .route("/api/v1/step-up", post(step_up_handler))
        .route("/static/login.js", get(static_login_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/sw.js", get(service_worker))
        .route("/static/app.css", get(static_css))
        .route("/static/app.js", get(static_js))
        .route("/static/icon.svg", get(static_icon))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw))
        .layer(middleware::from_fn(method_guard))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

fn is_public_path(path: &str) -> bool {
    path == "/healthz"
        || path == "/login"
        || path == "/api/v1/auth/session"
        || path == "/api/v1/node-agent/heartbeat"
        || path == "/manifest.webmanifest"
        || path == "/sw.js"
        || path.starts_with("/static/")
}

async fn security_headers(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let mut res = next.run(request).await;
    let h = res.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "x-sunrise-panel-version",
        HeaderValue::from_static(crate::VERSION),
    );
    if !h.contains_key(CACHE_CONTROL) {
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if state.cfg.tls_terminated || state.cfg.public_origin.starts_with("https://") {
        h.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}

fn is_e1b_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/panels/") && path.contains("/actions/")
}

fn is_e1c_mutation_path(path: &str) -> bool {
    path == "/api/v1/previews"
        || (path.starts_with("/api/v1/servers/")
            && (path.ends_with("/config/preview") || path.ends_with("/permissions/preview")))
}

fn is_e1d_ingest_path(path: &str) -> bool {
    path == "/api/v1/node-agent/heartbeat"
}

fn is_e1f_mods_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/servers/")
        && (path.ends_with("/mods/upload") || path.ends_with("/mods/report-applied"))
}

fn is_f2_datapacks_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/servers/")
        && (path.ends_with("/datapacks/upload")
            || path.ends_with("/datapacks/reload")
            || path.ends_with("/datapacks/runtime"))
}

fn is_f3_resourcepacks_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/servers/")
        && (path.ends_with("/resource-packs/upload")
            || path.ends_with("/resource-packs/activate")
            || path.ends_with("/resource-packs/external-url")
            || path.ends_with("/resource-packs/remove")
            || path.ends_with("/resource-packs/rollback")
            || path.ends_with("/resource-packs/properties/preview"))
}

fn is_h3_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/servers/")
        && (path.ends_with("/files")
            || path.ends_with("/files/write")
            || path.ends_with("/config/properties")
            || path.ends_with("/config/properties/preview")
            || path.ends_with("/backups")
            || (path.contains("/backups/") && path.ends_with("/preview")))
}

fn is_w5_snapshot_mutation_path(path: &str) -> bool {
    path.starts_with("/api/v1/servers/")
        && path.contains("/plugins/")
        && path.ends_with("/snapshot")
}

fn is_h2_auth_mutation_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/auth/session" | "/api/v1/auth/logout" | "/api/v1/step-up"
    )
}

/// Typed POST action/ingest routes are the only mutating routes; everything else stays closed.
async fn method_guard(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    if method == Method::POST
        && (is_e1b_mutation_path(&path)
            || is_e1c_mutation_path(&path)
            || is_e1d_ingest_path(&path)
            || is_e1f_mods_mutation_path(&path)
            || is_f2_datapacks_mutation_path(&path)
            || is_f3_resourcepacks_mutation_path(&path)
            || is_h3_mutation_path(&path)
            || is_w5_snapshot_mutation_path(&path)
            || is_h2_auth_mutation_path(&path))
    {
        return next.run(request).await;
    }
    if method != Method::GET && method != Method::HEAD {
        let mut res = (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({
                "schema_version": 1,
                "code": "read_only_mode",
                "message": "read-only route inventory; only typed POST action routes are enabled",
                "method": method.as_str(),
            })),
        )
            .into_response();
        res.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return res;
    }
    let mut res = next.run(request).await;
    res.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    res
}

async fn auth_mw(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if is_public_path(&path) {
        return next.run(request).await;
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .or_else(|| request.extensions().get::<SocketAddr>().map(|a| a.ip()));
    let Some(peer) = peer else {
        return unauthorized(&path, "no peer address");
    };
    let is_mutation = request.method() == Method::POST;
    let query = request.uri().query().map(str::to_string);
    let headers = request.headers().clone();
    match resolve_principal(&state.store, &state.cfg, peer, &headers).await {
        Ok((identity, principal)) => {
            if is_mutation
                && let Err(err) = validate_csrf_origin(
                    &principal,
                    &headers,
                    query.as_deref(),
                    &state.cfg.public_origin,
                )
            {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err.code(),
                    "request origin/CSRF check failed",
                );
            }
            let mut req = request;
            req.extensions_mut().insert(identity);
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(failure) => {
            let _ = state.store.append_audit(
                "anonymous",
                "access.denied",
                &format!("access denied: {}", failure.code()),
                Some(&path),
                None,
                None,
                &json!({ "code": failure.code(), "path": path }).to_string(),
            );
            unauthorized(&path, failure.code())
        }
    }
}

fn unauthorized(path: &str, reason: &str) -> Response {
    if path.starts_with("/api/") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "schema_version": 1,
                "code": "unauthorized",
                "message": "read-only identity required",
                "details": { "reason": reason }
            })),
        )
            .into_response();
    }
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign in required · sunrise-panel</title>\
<link rel=\"stylesheet\" href=\"/static/app.css\"></head><body><main class=\"content stand-alone\">\
<h1>401 · Read-only identity required</h1>\
<p>sunrise-panel accepts a scoped bearer token or session issued by the local CLI, or a Tailscale identity resolved through the local tailscaled LocalAPI WhoIs endpoint. Client-supplied identity headers are never trusted.</p>\
<p class=\"muted\">reason: {}</p></main></body></html>",
        html::clean(reason, 128)
    );
    (
        StatusCode::UNAUTHORIZED,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

fn role_scope_labels(principal: &Principal) -> (String, String) {
    let Some(grant) = principal.grants.iter().max_by_key(|g| g.role.rank()) else {
        return ("viewer".into(), "none".into());
    };
    let role = match grant.role {
        crate::rbac::Role::Viewer => "Viewer",
        crate::rbac::Role::Helper => "Helper",
        crate::rbac::Role::Moderator => "Moderator",
        crate::rbac::Role::Admin => "Admin",
        crate::rbac::Role::Owner => "Owner",
    };
    let scope = match &grant.scope {
        crate::rbac::Scope::Network => "network".to_string(),
        crate::rbac::Scope::Node { node_id } => format!("node:{node_id}"),
        crate::rbac::Scope::Server { server_id } => format!("server:{server_id}"),
        crate::rbac::Scope::Proxy { proxy_id } => format!("proxy:{proxy_id}"),
    };
    (role.to_string(), scope)
}

fn build_chrome(
    state: &AppState,
    principal: &Principal,
    current_server: Option<&str>,
    active_tab: &'static str,
) -> html::PageChrome {
    let (role_label, scope_label) = role_scope_labels(principal);
    let mut groups: Vec<html::NavGroup> = Vec::new();
    let item = |key: &'static str, href: &str, label: &str| html::NavItem {
        key,
        href: href.to_string(),
        label: label.to_string(),
    };

    let mut overview = Vec::new();
    if has_any_permission(state, principal, Permission::PanelRead) {
        overview.push(item("flight", "/", "Flight Board"));
    }
    groups.push(html::NavGroup {
        label: "Overview",
        items: overview,
    });

    let mut servers = Vec::new();
    if has_any_permission(state, principal, Permission::PanelRead) {
        servers.push(item("servers", "/servers", "All Servers"));
    }
    if can_at_network(principal, Permission::PanelRead) {
        servers.push(item("panels", "/panels", "Plugin Panels"));
    }
    if can_at_network(principal, Permission::PanelModsRead) {
        servers.push(item("plugins", "/plugins", "Plugin Catalog"));
    }
    groups.push(html::NavGroup {
        label: "Servers",
        items: servers,
    });

    let mut nodes = Vec::new();
    if can_at_network(principal, Permission::PanelHostRead)
        || state
            .nodes
            .iter()
            .any(|n| can_read_node(principal, &n.node_id))
    {
        nodes.push(item("nodes", "/nodes", "All Nodes"));
    }
    groups.push(html::NavGroup {
        label: "Nodes",
        items: nodes,
    });

    let mut moderation = Vec::new();
    if has_any_permission(state, principal, Permission::PanelReportsRead) {
        moderation.push(item("reports", "/reports", "Reports"));
    }
    if has_any_permission(state, principal, Permission::PanelAnticheatRead) {
        moderation.push(item("anticheat", "/anticheat", "Anti-Cheat"));
    }
    if can_at_network(principal, Permission::PanelEconomyRead) {
        moderation.push(item("economy", "/economy", "Economy"));
    }
    if can_at_network(principal, Permission::PanelReportsRead) {
        moderation.push(item("staff", "/staff", "Staff"));
    }
    if can_at_network(principal, Permission::PanelAppealsHandle) {
        moderation.push(item("appeals", "/appeals", "Appeals"));
    }
    if can_at_network(principal, Permission::PanelLiveopsManage) {
        moderation.push(item("liveops", "/liveops", "Live-Ops"));
    }
    groups.push(html::NavGroup {
        label: "Moderation",
        items: moderation,
    });

    let mut operations = Vec::new();
    let proxies = state.proxy_views();
    if can_at_network(principal, Permission::PanelProxyRead)
        || proxies
            .iter()
            .any(|p| can_read_proxy(principal, &p.state.proxy_id))
    {
        operations.push(item("proxy", "/proxy", "Proxy"));
    }
    if can_at_network(principal, Permission::PanelRead) {
        operations.push(item("restarts", "/restarts", "Restarts"));
    }
    if can_at_network(principal, Permission::PanelAuditRead) {
        operations.push(item("audit", "/audit", "Audit"));
    }
    groups.push(html::NavGroup {
        label: "Operations",
        items: operations,
    });

    let servers_list: Vec<(String, String)> = state
        .servers()
        .into_iter()
        .filter(|s| can_read_server(principal, s))
        .map(|s| {
            (
                s.server_id.clone(),
                format!("{} · {}", s.label, s.server_id),
            )
        })
        .collect();
    let mut subnav = Vec::new();
    if let Some(server_id) = current_server {
        if state
            .server(server_id)
            .is_some_and(|s| can_read_server(principal, &s))
        {
            subnav.push(html::NavItem {
                key: "overview",
                href: format!("/servers/{server_id}"),
                label: "Overview".into(),
            });
        }
        let mut push = |key: &'static str, suffix: &str, label: &str, perm: Permission| {
            if can_at_server(state, principal, perm, server_id) {
                subnav.push(html::NavItem {
                    key,
                    href: format!("/servers/{server_id}{suffix}"),
                    label: label.to_string(),
                });
            }
        };
        push("console", "/console", "Console", Permission::PanelLogsRead);
        push("mods", "/mods", "Mods", Permission::PanelModsRead);
        push(
            "datapacks",
            "/datapacks",
            "Datapacks",
            Permission::PanelDatapacksRead,
        );
        push(
            "resource-packs",
            "/resource-packs",
            "Resource Packs",
            Permission::PanelResourcepacksRead,
        );
        push("config", "/config", "Config", Permission::PanelConfigRead);
        push(
            "permissions",
            "/permissions",
            "Permissions",
            Permission::PanelPermsRead,
        );
        push("files", "/files", "Files", Permission::PanelFilesRead);
        push(
            "backups",
            "/backups",
            "Backups",
            Permission::PanelBackupRead,
        );
    }

    html::PageChrome {
        role_label,
        scope_label,
        nav_groups: groups,
        servers: servers_list,
        current_server: current_server.map(str::to_string),
        active_tab,
        subnav,
    }
}

fn render_with_chrome(
    state: &AppState,
    identity: &Identity,
    chrome: &html::PageChrome,
    title: &str,
    active: &str,
    content: &str,
) -> Html<String> {
    let now = now_ms();
    let tls = if state.cfg.tls_terminated || state.cfg.public_origin.starts_with("https://") {
        "TLS 1.2+"
    } else {
        "loopback/tailnet HTTP"
    };
    Html(html::page(
        title,
        active,
        identity,
        chrome,
        &state.build_hash,
        host::current_rss_kib(),
        now,
        tls,
        content,
    ))
}

fn render(
    state: &AppState,
    identity: &Identity,
    principal: &Principal,
    title: &str,
    active: &str,
    content: &str,
) -> Html<String> {
    let chrome = build_chrome(state, principal, None, "");
    render_with_chrome(state, identity, &chrome, title, active, content)
}

#[allow(clippy::too_many_arguments)]
fn render_server(
    state: &AppState,
    identity: &Identity,
    principal: &Principal,
    title: &str,
    active: &str,
    server_id: &str,
    active_tab: &'static str,
    content: &str,
) -> Html<String> {
    let chrome = build_chrome(state, principal, Some(server_id), active_tab);
    render_with_chrome(state, identity, &chrome, title, active, content)
}

fn render_restricted(
    state: &AppState,
    identity: &Identity,
    title: &str,
    content: &str,
) -> Html<String> {
    let chrome = html::PageChrome::default();
    render_with_chrome(state, identity, &chrome, title, "", content)
}

fn not_found_page(state: &AppState, identity: &Identity, message: &str) -> Response {
    let content = format!(
        "<section class=\"card\"><h1>404 · Not found</h1><p>{}</p><p><a href=\"/\">Back to Flight Board</a></p></section>",
        html::clean(message, 200)
    );
    (
        StatusCode::NOT_FOUND,
        render_restricted(state, identity, "Not found", &content),
    )
        .into_response()
}

async fn not_found(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if request.uri().path().starts_with("/api/") {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown API route");
    }
    let identity = request
        .extensions()
        .get::<Identity>()
        .cloned()
        .unwrap_or(Identity {
            login: "anonymous".into(),
            display_name: "anonymous".into(),
            source: IdentitySource::DevLoopback,
        });
    not_found_page(&state, &identity, "The requested route does not exist.")
}

fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "schema_version": 1, "code": code, "message": message })),
    )
        .into_response()
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({
        "status": "ok",
        "service": "sunrise-panel",
        "read_only": true,
        "mode": "rbac",
    }))
}

async fn static_css() -> Response {
    asset_response("text/css; charset=utf-8", include_str!("../static/app.css"))
}

async fn static_js() -> Response {
    asset_response(
        "application/javascript; charset=utf-8",
        include_str!("../static/app.js"),
    )
}

async fn static_icon() -> Response {
    asset_response("image/svg+xml", include_str!("../static/icon.svg"))
}

async fn manifest() -> Response {
    asset_response(
        "application/manifest+json",
        include_str!("../static/manifest.webmanifest"),
    )
}

async fn service_worker() -> Response {
    asset_response(
        "application/javascript; charset=utf-8",
        include_str!("../static/sw.js"),
    )
}

fn asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

async fn static_login_js() -> Response {
    asset_response(
        "application/javascript; charset=utf-8",
        include_str!("../static/login.js"),
    )
}

async fn login_page() -> Response {
    let body = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Sign in · sunrise-panel</title>\
<link rel=\"stylesheet\" href=\"/static/app.css\"></head>\
<body><main class=\"content stand-alone\">\
<header class=\"page-head\"><h1>Sign in to sunrise-panel</h1>\
<p class=\"muted\">Dawn control plane · browser session login</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Scoped token sign-in</h2></div>\
<p class=\"muted\">Paste a scoped <code>sr_live_</code> token. Tokens are verified hashed at rest; the raw token is never stored or logged. Successful login creates a rotating <code>HttpOnly; SameSite=Strict</code> session cookie bound to a CSRF token.</p>\
<form id=\"login-form\" class=\"form-grid\" autocomplete=\"off\">\
<label for=\"login-token\">Scoped token</label>\
<input id=\"login-token\" name=\"token\" type=\"password\" required minlength=\"79\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"sr_live_...\">\
<div><button type=\"submit\" class=\"btn-primary\">Sign in</button></div>\
<div id=\"login-status\" class=\"muted\" role=\"status\"></div>\
</form></section>\
<section class=\"card\"><div class=\"card-head\"><h2>How to mint a token</h2></div>\
<p>From the server host, run:</p>\
<pre><code>sunrise-panel token issue --role admin --scope network --name browser-login</code></pre>\
<p>Or use the bootstrap admin token issued by <code>sunrise-setup</code>. The raw token is printed once to stdout; keep it secret. Revoke it with <code>sunrise-panel token revoke &lt;prefix&gt;</code>.</p></section>\
</main><script src=\"/static/login.js\" defer></script></body></html>";
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

fn login_rate_keys(peer: std::net::IpAddr, token: &str) -> Vec<String> {
    let mut keys = vec![format!("login:ip:{peer}")];
    let mut parts = token.split('_');
    if parts.next() == Some("sr")
        && parts.next() == Some("live")
        && let Some(prefix) = parts.next()
        && prefix.len() == 8
    {
        keys.push(format!("login:prefix:{prefix}"));
    }
    keys
}

fn auth_origin_ok(cfg: &crate::config::Config, headers: &HeaderMap) -> bool {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        let origin = origin.trim().trim_end_matches('/');
        let expected = cfg.public_origin.trim().trim_end_matches('/');
        if origin != expected {
            return false;
        }
    }
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !site.trim().eq_ignore_ascii_case("same-origin")
    {
        return false;
    }
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    token: String,
}

fn login_deny(
    state: &AppState,
    keys: &[String],
    status: StatusCode,
    code: &str,
    message: &str,
    retry_after: Option<u64>,
) -> Response {
    let now = now_ms();
    {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        for key in keys {
            limiter.record_failure(
                key,
                now,
                LOGIN_MAX_FAILURES,
                LOGIN_WINDOW_MS,
                LOGIN_BACKOFF_BASE_MS,
                LOGIN_BACKOFF_MAX_MS,
            );
        }
    }
    let _ = state.store.append_audit(
        "anonymous",
        "auth.login.failed",
        &format!("browser login failed: {code}"),
        Some("auth/session"),
        None,
        None,
        &json!({ "result": "denied", "code": code }).to_string(),
    );
    let mut res = api_error(status, code, message);
    if let Some(secs) = retry_after {
        res.headers_mut().insert(
            RETRY_AFTER,
            HeaderValue::from_str(&secs.to_string()).unwrap_or(HeaderValue::from_static("1")),
        );
    }
    res
}

async fn auth_session_create(
    State(state): State<Arc<AppState>>,
    Extension(ConnectInfo(peer)): Extension<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    if !auth_origin_ok(&state.cfg, &headers) {
        return api_error(
            StatusCode::FORBIDDEN,
            "origin_rejected",
            "request origin check failed",
        );
    }
    let Ok(Json(req)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed login request body",
        );
    };
    let token = req.token.trim();
    if token.is_empty() || token.len() > 256 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "token is required",
        );
    }
    let keys = login_rate_keys(peer.ip(), token);
    let now = now_ms();
    let limited_for = {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        keys.iter().find_map(|key| limiter.is_limited(key, now))
    };
    if let Some(secs) = limited_for {
        return login_deny(
            &state,
            &keys,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many failed login attempts; retry later",
            Some(secs),
        );
    }
    let Some(info) = state.store.verify_scoped_token(token) else {
        return login_deny(
            &state,
            &keys,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid or expired scoped token",
            None,
        );
    };
    let Some(role) = Role::parse(&info.role) else {
        return login_deny(
            &state,
            &keys,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid or expired scoped token",
            None,
        );
    };
    let Some(scope) = Scope::from_parts(&info.scope_kind, &info.scope_id) else {
        return login_deny(
            &state,
            &keys,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid or expired scoped token",
            None,
        );
    };
    if let Some(old) = cookie_value(&headers, session_cookie_name(cookie_secure(&state.cfg))) {
        let _ = state.store.delete_session(&old);
    }
    let actor_id = format!("token:{}", info.prefix);
    let session = match state.store.create_session(
        &actor_id,
        role.as_str(),
        &info.scope_kind,
        &info.scope_id,
        SESSION_ABSOLUTE_TTL_SECS,
    ) {
        Ok(s) => s,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "could not create session",
            );
        }
    };
    {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        for key in &keys {
            limiter.record_success(key);
        }
    }
    let _ = state.store.append_audit(
        &actor_id,
        "auth.login.success",
        "browser session created",
        Some("auth/session"),
        None,
        None,
        &json!({
            "result": "ok",
            "role": role.as_str(),
            "scope": scope.label(),
        })
        .to_string(),
    );
    let cookie = session_cookie_header(
        &session.session_id,
        SESSION_ABSOLUTE_TTL_SECS,
        cookie_secure(&state.cfg),
    );
    let mut res = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "role": role.as_str(),
            "scope": scope.label(),
            "csrf_token": session.csrf_token,
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, value);
    }
    res
}

async fn auth_logout(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    let (session_id, removed) = match &principal.method {
        AuthMethod::Session { session_id, .. } => {
            (session_id.clone(), state.store.delete_session(session_id))
        }
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "session_required",
                "logout requires a browser session",
            );
        }
    };
    let _ = session_id;
    let _ = state.store.append_audit(
        &principal.actor_id,
        "auth.logout",
        "browser session revoked",
        Some("auth/logout"),
        None,
        None,
        &json!({ "result": "ok", "revoked": removed }).to_string(),
    );
    let cookie = clear_session_cookie_header(cookie_secure(&state.cfg));
    let mut res = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, value);
    }
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpRequest {
    #[serde(alias = "reverify_token", alias = "sr_live_token")]
    token: String,
    reason: String,
    #[serde(alias = "action_kind")]
    action: String,
    server_id: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default, alias = "expected_revision")]
    revision: Option<u64>,
}

fn step_up_deny(
    state: &AppState,
    principal: &Principal,
    keys: &[String],
    status: StatusCode,
    code: &str,
    message: &str,
    detail: Value,
) -> Response {
    let now = now_ms();
    {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        for key in keys {
            limiter.record_failure(
                key,
                now,
                STEP_UP_MAX_FAILURES,
                STEP_UP_WINDOW_MS,
                STEP_UP_BACKOFF_BASE_MS,
                STEP_UP_BACKOFF_MAX_MS,
            );
        }
    }
    let _ = state.store.append_audit(
        &principal.actor_id,
        "step_up.denied",
        &format!("step-up denied: {code}"),
        Some("step_up"),
        None,
        None,
        &json!({ "result": "denied", "code": code, "detail": detail }).to_string(),
    );
    api_error(status, code, message)
}

async fn step_up_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Extension(ConnectInfo(peer)): Extension<ConnectInfo<SocketAddr>>,
    body: Result<Json<StepUpRequest>, JsonRejection>,
) -> Response {
    let now = now_ms();
    let keys = vec![
        format!("step_up:actor:{}", principal.actor_id),
        format!("step_up:ip:{}", peer.ip()),
    ];
    {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        for key in &keys {
            if let Some(secs) = limiter.is_limited(key, now) {
                let mut res = api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "too many step-up attempts; retry later",
                );
                res.headers_mut().insert(
                    RETRY_AFTER,
                    HeaderValue::from_str(&secs.to_string())
                        .unwrap_or(HeaderValue::from_static("1")),
                );
                let _ = state.store.append_audit(
                    &principal.actor_id,
                    "step_up.denied",
                    "step-up denied: rate_limited",
                    Some("step_up"),
                    None,
                    None,
                    &json!({ "result": "denied", "code": "rate_limited" }).to_string(),
                );
                return res;
            }
        }
    }
    let Ok(Json(req)) = body else {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed step-up request body",
            json!({}),
        );
    };
    let reason = req.reason.trim();
    let action = req.action.trim();
    let server_id = req.server_id.trim();
    let resource = req
        .resource
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if reason.is_empty() || reason.len() > 512 || reason.chars().any(|c| c.is_control()) {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::BAD_REQUEST,
            "reason_required",
            "a non-empty printable reason is required",
            json!({ "action": action }),
        );
    }
    if action.is_empty()
        || action.len() > 64
        || !action
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "invalid action identifier",
            json!({}),
        );
    }
    if server_id.is_empty() || server_id.len() > 128 || server_id.chars().any(|c| c.is_control()) {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "invalid server_id",
            json!({ "action": action }),
        );
    }
    if let Some(resource) = resource
        && (resource.len() > 256 || resource.chars().any(|c| c.is_control()))
    {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "invalid resource",
            json!({ "action": action, "server_id": server_id }),
        );
    }
    let verified = state
        .store
        .verify_scoped_token(req.token.trim())
        .is_some_and(|info| format!("token:{}", info.prefix) == principal.actor_id);
    if !verified {
        return step_up_deny(
            &state,
            &principal,
            &keys,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "re-verification token is invalid",
            json!({ "action": action, "server_id": server_id }),
        );
    }
    let fingerprint = step_up_fingerprint(action, server_id, resource, req.revision);
    let session_id = principal.step_up_session_id();
    let token = match state.store.issue_step_up_ticket(
        session_id,
        &principal.actor_id,
        action,
        &fingerprint,
        req.revision,
        MAX_STEP_UP_TTL_SECS,
    ) {
        Ok(t) => t,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "could not issue step-up ticket",
            );
        }
    };
    {
        let mut limiter = state.auth_limiter.lock().unwrap_or_else(|p| p.into_inner());
        for key in &keys {
            limiter.record_success(key);
        }
    }
    let _ = state.store.append_audit(
        &principal.actor_id,
        "step_up.issued",
        "step-up ticket issued",
        Some("step_up"),
        None,
        None,
        &json!({
            "result": "ok",
            "action": action,
            "server_id": server_id,
            "resource": resource,
            "revision": req.revision,
            "ttl_secs": MAX_STEP_UP_TTL_SECS,
        })
        .to_string(),
    );
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "step_up_token": token,
            "expires_in_secs": MAX_STEP_UP_TTL_SECS,
        })),
    )
        .into_response()
}

async fn action_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((panel_id, action_id)): Path<(String, String)>,
    body: Result<Json<ActionRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(request)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed action request body",
        );
    };
    if request.panel_id != panel_id || request.action_id != action_id {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "route panel_id/action_id does not match request body",
        );
    }
    let mut plugin: Option<PluginActionClaim> = None;
    if let Some(row) = state.store.get_snapshot(&panel_id)
        && let Ok(descriptor) = serde_json::from_str::<PanelDescriptor>(&row.json)
        && let Some(action) = descriptor.actions.iter().find(|a| a.action_id == action_id)
    {
        if action.kind != request.kind {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "action kind does not match referenced plugin action",
            );
        }
        plugin = Some(PluginActionClaim {
            declared_danger: Some(action.danger),
            requested_permissions: descriptor.requested_permissions.clone(),
        });
    }
    let outcome = state
        .execute_mutation_async(principal.clone(), request.clone(), plugin)
        .await;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(outcome.body)).into_response()
}

fn require_server_permission(
    state: &AppState,
    principal: &Principal,
    permission: Permission,
    server_id: &str,
) -> Result<(), Response> {
    let target = TargetScope::Server {
        server_id: server_id.to_string(),
        node_id: state.server(server_id).map(|s| s.node_id.clone()),
    };
    crate::rbac::authorize(&principal.grants, permission, &target)
        .map(|_| ())
        .map_err(|reason| {
            api_error(
                StatusCode::FORBIDDEN,
                "forbidden",
                &format!("forbidden: {}", reason.as_str()),
            )
        })
}

fn require_network_permission(
    principal: &Principal,
    permission: Permission,
) -> Result<(), Response> {
    crate::rbac::authorize(&principal.grants, permission, &TargetScope::Network)
        .map(|_| ())
        .map_err(|reason| {
            api_error(
                StatusCode::FORBIDDEN,
                "forbidden",
                &format!("forbidden: {}", reason.as_str()),
            )
        })
}

async fn preview_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    body: Result<Json<PreviewRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(req)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed preview request body",
        );
    };
    match state
        .create_preview_async(principal.clone(), req.clone())
        .await
    {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(outcome) => {
            let status =
                StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(outcome.body)).into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigPreviewRequest {
    file: String,
    patch: ConfigPatch,
    base_sha256: String,
}

async fn api_config_preview(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ConfigPreviewRequest>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelConfigRead, &server_id)
    {
        return res;
    }
    let Ok(Json(req)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed config preview request body",
        );
    };
    match state.preview_config_file(&server_id, &req.file, &req.patch, &req.base_sha256) {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            err.code.as_str(),
            &err.message,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionPreviewRequest {
    tree: PermissionTreePatch,
}

fn actor_role(principal: &Principal) -> Result<crate::rbac::Role, Response> {
    principal
        .grants
        .iter()
        .map(|g| g.role)
        .max_by_key(|r| r.rank())
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "forbidden", "no role grant"))
}

async fn api_permissions_preview(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<PermissionPreviewRequest>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelPermsRead, &server_id)
    {
        return res;
    }
    let Ok(Json(req)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed permission preview request body",
        );
    };
    let role = match actor_role(&principal) {
        Ok(r) => r,
        Err(res) => return res,
    };
    match state.preview_permission_tree(&server_id, role, &req.tree) {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::from_u16(err.status()).unwrap_or(StatusCode::BAD_REQUEST),
            err.code(),
            &err.message(),
        ),
    }
}

#[derive(Deserialize)]
struct ConfigQuery {
    #[serde(default)]
    file: Option<String>,
}

async fn api_config_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(q): Query<ConfigQuery>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelConfigRead, &server_id)
    {
        return res;
    }
    let file = q.file.unwrap_or_else(|| "server.toml".into());
    match state.config_form_view(&server_id, &file) {
        Ok(view) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "view": view })),
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            err.code.as_str(),
            &err.message,
        ),
    }
}

async fn api_permissions_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelPermsRead, &server_id)
    {
        return res;
    }
    let view = state.permission_tree_view(&server_id);
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "view": view })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct FileQuery {
    #[serde(default)]
    path: Option<String>,
}

async fn api_files_list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<FileQuery>,
) -> Response {
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelFilesRead, "smp-main")
    {
        return res;
    }
    let jail = match FileJail::open(legacy_files_root(&state)) {
        Ok(j) => j,
        Err(e) => {
            return api_error(
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                e.code(),
                &e.message(),
            );
        }
    };
    match jail.list(q.path.as_deref().unwrap_or("")) {
        Ok(listing) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "listing": listing })),
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST),
            e.code(),
            &e.message(),
        ),
    }
}

async fn api_files_read(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<FileQuery>,
) -> Response {
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelFilesRead, "smp-main")
    {
        return res;
    }
    let path = q.path.unwrap_or_default();
    let jail = match FileJail::open(legacy_files_root(&state)) {
        Ok(j) => j,
        Err(e) => {
            return api_error(
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                e.code(),
                &e.message(),
            );
        }
    };
    match jail.read_text(&path) {
        Ok(file) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "file": file })),
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST),
            e.code(),
            &e.message(),
        ),
    }
}

async fn api_server_files_list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelFilesRead, &server_id)
    {
        return res;
    }
    let root = state.server_dir(&server_id);
    let _ = std::fs::create_dir_all(&root);
    let jail = match FileJail::open(&root) {
        Ok(j) => j,
        Err(e) => {
            return api_error(
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                e.code(),
                &e.message(),
            );
        }
    };
    match jail.list(q.path.as_deref().unwrap_or("")) {
        Ok(listing) => (
            StatusCode::OK,
            Json(json!({
                "schema_version": 1,
                "server_id": server_id,
                "listing": listing,
            })),
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST),
            e.code(),
            &e.message(),
        ),
    }
}

async fn api_server_files_read(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelFilesRead, &server_id)
    {
        return res;
    }
    let root = state.server_dir(&server_id);
    let _ = std::fs::create_dir_all(&root);
    let jail = match FileJail::open(&root) {
        Ok(j) => j,
        Err(e) => {
            return api_error(
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                e.code(),
                &e.message(),
            );
        }
    };
    let Some(path) = q.path.filter(|p| !p.trim().is_empty()) else {
        return (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "server_id": server_id, "file": null })),
        )
            .into_response();
    };
    match jail.read_text(&path) {
        Ok(file) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "server_id": server_id, "file": file })),
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST),
            e.code(),
            &e.message(),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFileWriteBody {
    path: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_b64: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn api_server_files_write(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ServerFileWriteBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed file write request body",
        );
    };
    let content_b64 = match (body.content_b64, body.content) {
        (Some(b64), _) => b64,
        (None, Some(text)) => crate::mods::encode_base64(text.as_bytes()),
        (None, None) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "file content is required",
            );
        }
    };
    let now = now_ms();
    let revision = body
        .expected_revision
        .unwrap_or_else(|| state.revision_for(&format!("files:{server_id}:{}", body.path)));
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "files.panel".into(),
        action_id: "write".into(),
        kind: wire::ActionKind::FileWrite,
        target: wire::ActionTarget::File {
            server_id: server_id.clone(),
            path: body.path.clone(),
        },
        expected_revision: revision,
        idempotency_key: body
            .idempotency_key
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| make_uuidv7(now)),
        reason: body.reason,
        step_up_token: body.step_up_token,
        input: wire::ActionInput::FileWrite {
            path: body.path,
            content_b64,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PropertiesBody {
    #[serde(default)]
    content: Option<String>,
    #[serde(
        default,
        alias = "changes",
        alias = "properties",
        alias = "patch",
        alias = "edits"
    )]
    updates: BTreeMap<String, Option<String>>,
    base_sha256: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn api_properties_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelConfigRead, &server_id)
    {
        return res;
    }
    match state.server_properties_view(&server_id) {
        Ok(view) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "view": view })),
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            err.code.as_str(),
            &err.message,
        ),
    }
}

async fn api_properties_preview(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<PropertiesBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelConfigRead, &server_id)
    {
        return res;
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed server.properties preview request body",
        );
    };
    match state.preview_server_properties(
        &server_id,
        body.content.as_deref(),
        &body.updates,
        &body.base_sha256,
    ) {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            err.code.as_str(),
            &err.message,
        ),
    }
}

async fn api_properties_apply(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<PropertiesBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed server.properties apply request body",
        );
    };
    let now = now_ms();
    let revision = body
        .expected_revision
        .unwrap_or_else(|| state.revision_for(&format!("config:{server_id}:server.properties")));
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "config.panel".into(),
        action_id: "properties".into(),
        kind: wire::ActionKind::ServerPropertiesApply,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: revision,
        idempotency_key: body
            .idempotency_key
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| make_uuidv7(now)),
        reason: body.reason,
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ServerPropertiesApply {
            server_id,
            content: body.content,
            updates: body.updates,
            base_sha256: Some(body.base_sha256),
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupCreateBody {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn api_backups_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelBackupRead, &server_id)
    {
        return res;
    }
    let backups: Vec<_> = state
        .backups()
        .into_iter()
        .filter(|b| b.server_id == server_id)
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "server_id": server_id,
            "revision": state.revision_for(&format!("backups:{server_id}")),
            "backups": backups,
        })),
    )
        .into_response()
}

async fn api_backups_create(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<BackupCreateBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed backup create request body",
        );
    };
    let now = now_ms();
    let revision = body
        .expected_revision
        .unwrap_or_else(|| state.revision_for(&format!("backups:{server_id}")));
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "backup.panel".into(),
        action_id: "create".into(),
        kind: wire::ActionKind::BackupCreate,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: revision,
        idempotency_key: body
            .idempotency_key
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| make_uuidv7(now)),
        reason: body.reason.filter(|r| !r.trim().is_empty()),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::BackupCreate {
            server_id,
            label: body.label.filter(|l| !l.trim().is_empty()),
        },
    };
    finish_action_response(&state, &principal, &request).await
}

async fn api_backup_preview(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((server_id, backup_id)): Path<(String, String)>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let req = PreviewRequest::BackupRestore {
        server_id,
        backup_id,
    };
    match state
        .create_preview_async(principal.clone(), req.clone())
        .await
    {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(outcome) => {
            let status =
                StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(outcome.body)).into_response()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn action_button(
    label: &str,
    class: &str,
    panel: &str,
    action_id: &str,
    kind: &str,
    server_id: &str,
    revision: u64,
    input: Value,
    target: Option<Value>,
    reason_mode: &str,
    confirm: Option<&str>,
    preview: Option<&str>,
) -> String {
    let url = format!("/api/v1/panels/{panel}/actions/{action_id}");
    let mut attrs = format!(
        "type=\"button\" class=\"{}\" data-action=\"{}\" data-panel=\"{}\" data-action-id=\"{}\" data-kind=\"{}\" data-server=\"{}\" data-revision=\"{}\" data-input=\"{}\" data-reason=\"{}\"",
        html::esc(class),
        html::esc(&url),
        html::esc(panel),
        html::esc(action_id),
        html::esc(kind),
        html::esc(server_id),
        revision,
        html::esc(&input.to_string()),
        html::esc(reason_mode),
    );
    if let Some(t) = target {
        attrs.push_str(&format!(" data-target=\"{}\"", html::esc(&t.to_string())));
    }
    if let Some(c) = confirm {
        attrs.push_str(&format!(" data-confirm=\"{}\"", html::esc(c)));
    }
    if let Some(p) = preview {
        attrs.push_str(&format!(" data-preview=\"{}\"", html::esc(p)));
    }
    format!("<button {attrs}>{}</button>", html::clean(label, 80))
}

fn lifecycle_controls(state: &AppState, principal: &Principal, server_id: &str) -> String {
    if !can_at_server(
        state,
        principal,
        Permission::PanelLifecycleExecute,
        server_id,
    ) {
        return "<p class=\"muted\">Lifecycle controls require panel.lifecycle.execute.</p>".into();
    }
    let revision = state.lifecycle_revision(server_id);
    let mut out = String::from("<div class=\"action-toolbar\">");
    for (label, action, op, class, confirm) in [
        ("Start", "start", "start", "btn-primary btn-sm", None),
        (
            "Stop",
            "stop",
            "graceful_stop",
            "btn-secondary btn-sm",
            Some("Gracefully stop this server?"),
        ),
        (
            "Restart",
            "restart",
            "restart",
            "btn-secondary btn-sm",
            Some("Restart this server?"),
        ),
        (
            "Kill",
            "kill",
            "kill",
            "btn-danger btn-sm",
            Some("Force kill this server? Unsaved state may be lost."),
        ),
    ] {
        let input = json!({
            "kind": "server_lifecycle",
            "server_id": server_id,
            "op": op,
            "countdown_secs": 0,
        });
        out.push_str(&action_button(
            label,
            class,
            "lifecycle.panel",
            action,
            "server_lifecycle",
            server_id,
            revision,
            input,
            None,
            "required",
            confirm,
            None,
        ));
        out.push(' ');
    }
    out.push_str("</div>");
    out
}

#[allow(clippy::too_many_arguments)]
fn action_form_open(
    class: &str,
    panel: &str,
    action_id: &str,
    kind: &str,
    server_id: &str,
    revision: u64,
    target: Option<&Value>,
    input_json: Option<&Value>,
    reason_mode: &str,
    confirm: Option<&str>,
    preview: Option<&str>,
) -> String {
    let url = format!("/api/v1/panels/{panel}/actions/{action_id}");
    let mut attrs = format!(
        "class=\"{}\" data-action-form data-action=\"{}\" data-panel=\"{}\" data-action-id=\"{}\" data-kind=\"{}\" data-server=\"{}\" data-revision=\"{}\" data-reason=\"{}\"",
        html::esc(class),
        html::esc(&url),
        html::esc(panel),
        html::esc(action_id),
        html::esc(kind),
        html::esc(server_id),
        revision,
        html::esc(reason_mode),
    );
    if let Some(t) = target {
        attrs.push_str(&format!(" data-target=\"{}\"", html::esc(&t.to_string())));
    }
    if let Some(i) = input_json {
        attrs.push_str(&format!(" data-input=\"{}\"", html::esc(&i.to_string())));
    }
    if let Some(c) = confirm {
        attrs.push_str(&format!(" data-confirm=\"{}\"", html::esc(c)));
    }
    if let Some(p) = preview {
        attrs.push_str(&format!(" data-preview=\"{}\"", html::esc(p)));
    }
    format!("<form {attrs}>")
}

async fn config_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    }
    if !can_at_server(&state, &principal, Permission::PanelConfigRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.config.read is required");
    }
    let can_edit_props = can_at_server(&state, &principal, Permission::PanelConfigEdit, &server_id);
    let props_html = match state.server_properties_view(&server_id) {
        Ok(view) => {
            let base = view["base_sha256"].as_str().unwrap_or("").to_string();
            let rev = view["revision"].as_u64().unwrap_or(1);
            let redacted = view["content_redacted"].as_str().unwrap_or("");
            let form_html = if can_edit_props {
                let mut open = action_form_open(
                    "form-grid",
                    "config.panel",
                    "properties",
                    "server_properties_apply",
                    &server_id,
                    rev,
                    None,
                    None,
                    "required",
                    Some("Apply server.properties change?"),
                    None,
                );
                open.push_str(&format!(
                    "<input type=\"hidden\" name=\"server_id\" value=\"{}\"><input type=\"hidden\" name=\"base_sha256\" value=\"{}\">\
<div class=\"field\"><label>Lossless property updates (one key=value per line; prefix key with ! to remove)<textarea name=\"updates\" data-type=\"kv-lines\" placeholder=\"motd=Hello Sunrise\"></textarea></label></div>\
<button type=\"submit\" class=\"btn-primary\">Apply property updates</button></form>",
                    html::esc(&server_id),
                    html::esc(&base)
                ));
                let mut full = action_form_open(
                    "form-grid",
                    "config.panel",
                    "properties-content",
                    "server_properties_apply",
                    &server_id,
                    rev,
                    None,
                    None,
                    "required",
                    Some("Replace server.properties content?"),
                    None,
                );
                full.push_str(&format!(
                    "<input type=\"hidden\" name=\"server_id\" value=\"{}\"><input type=\"hidden\" name=\"base_sha256\" value=\"{}\">\
<div class=\"field\"><label>Full file editor (lossless) <textarea name=\"content\" rows=\"8\" placeholder=\"Full server.properties content\"></textarea></label></div>\
<button type=\"submit\" class=\"btn-secondary\">Save full file</button></form>",
                    html::esc(&server_id),
                    html::esc(&base)
                ));
                format!("{open}{full}")
            } else {
                "<p class=\"muted\">Your role can view server.properties but not edit it (panel.config.edit required).</p>".into()
            };
            format!(
                "<section class=\"card\"><div class=\"card-head\"><h2>server.properties (lossless)</h2><span class=\"muted\">revision {rev} · base SHA-256 <code>{base}</code></span></div>\
<p class=\"muted\">Preserves comments, ordering, line endings and untouched keys. Secrets such as <code>rcon.password</code> are redacted below; updates use CAS + pre-change snapshot + audit-before-apply.</p>\
<pre class=\"logfeed\">{redacted}</pre>{form_html}</section>",
                rev = rev,
                base = html::esc(&base),
                redacted = html::clean(redacted, 8192),
            )
        }
        Err(err) => format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>server.properties (lossless)</h2></div><p class=\"muted\">server.properties unavailable: {}</p></section>",
            html::clean(&err.message, 300)
        ),
    };
    let content = match state.config_form_view(&server_id, "server.toml") {
        Ok(view) => {
            let rows: String = view
                .fields
                .iter()
                .map(|f| {
                    format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        html::clean(&f.key, 64),
                        html::clean(&f.kind, 32),
                        html::clean(&f.value, 128),
                        if f.required { "required" } else { "optional" }
                    )
                })
                .collect();
            let rows = if rows.is_empty() {
                "<tr><td colspan=\"4\" class=\"muted\">No config fields available.</td></tr>"
                    .to_string()
            } else {
                rows
            };
            format!(
                "<header class=\"page-head\"><h1>ConfigForm · {}</h1><p class=\"muted\">Schema-validated config editor · revision {} · base SHA-256 <code>{}</code></p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>server.toml</h2></div>\
<table class=\"data-table\"><thead><tr><th scope=\"col\">Field</th><th scope=\"col\">Type</th><th scope=\"col\">Value</th><th scope=\"col\">Requirement</th></tr></thead><tbody>{rows}</tbody></table></section>\
{props_html}\
<section class=\"card\"><div class=\"card-head\"><h2>Apply / Undo API</h2></div><p class=\"muted\">Use the typed <code>config_apply</code> and <code>config_undo</code> actions with base_sha256, expected_revision, step-up and reason. Pre-edit snapshots are stored as EvidenceRefs.</p></section>",
                html::esc(&view.server_id),
                view.revision,
                html::esc(&view.base_sha256),
            )
        }
        Err(err) => format!(
            "<header class=\"page-head\"><h1>ConfigForm · {}</h1><p class=\"muted\">No editable config loaded: {}</p></header>\
<section class=\"card\"><p>{}</p></section>{props_html}",
            html::esc(&server_id),
            html::clean(&err.message, 200),
            html::clean(&err.message, 400),
        ),
    };
    render_server(
        &state,
        &identity,
        &principal,
        "ConfigForm",
        "servers",
        &server_id,
        "config",
        &content,
    )
    .into_response()
}

fn permissions_content(state: &AppState, server_id: &str) -> String {
    let view = state.permission_tree_view(server_id);
    let groups: String = view
        .tree
        .groups
        .values()
        .map(|g| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::clean(&g.parents.join(", "), 128),
                g.weight,
                html::clean(
                    &g.permissions.iter().cloned().collect::<Vec<_>>().join(", "),
                    256
                ),
                html::clean(&format!("{:?}", g.contexts), 128),
                html::clean(&format!("{:?}", g.role), 32),
            )
        })
        .collect();
    let groups = if groups.is_empty() {
        "<tr><td colspan=\"5\" class=\"muted\">No permission groups configured for this server.</td></tr>".to_string()
    } else {
        groups
    };
    let users: String = view
        .tree
        .users
        .iter()
        .map(|(name, u)| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::clean(name, 64),
                html::clean(&u.groups.join(", "), 128),
                html::clean(
                    &u.permissions.iter().cloned().collect::<Vec<_>>().join(", "),
                    256
                ),
                html::clean(&format!("{:?}", u.contexts), 128),
            )
        })
        .collect();
    let users = if users.is_empty() {
        "<tr><td colspan=\"4\" class=\"muted\">No permission users configured for this server.</td></tr>".to_string()
    } else {
        users
    };
    format!(
        "<header class=\"page-head\"><h1>PermissionTree · {sid}</h1><p class=\"muted\">sunrise-perms versioned editor · revision {rev} · base SHA-256 <code>{base}</code></p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Groups</h2></div><p class=\"muted\">Use <code>permission_tree_apply</code> or the permissions preview API with base_sha256, expected_revision, step-up and reason. Cycles, unknown groups/nodes and self-escalation are rejected server-side.</p>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Parents</th><th scope=\"col\">Weight</th><th scope=\"col\">Permissions</th><th scope=\"col\">Contexts</th><th scope=\"col\">Role</th></tr></thead><tbody>{groups}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Users</h2></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">User</th><th scope=\"col\">Groups</th><th scope=\"col\">Permissions</th><th scope=\"col\">Contexts</th></tr></thead><tbody>{users}</tbody></table></div></section>",
        sid = html::esc(server_id),
        rev = view.revision,
        base = html::esc(&view.base_sha256),
    )
}

async fn permissions_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_server(&state, &principal, Permission::PanelPermsRead, "smp-main") {
        return forbidden_page(&state, &identity, "panel.perms.read is required");
    }
    let content = permissions_content(&state, "smp-main");
    render(
        &state,
        &identity,
        &principal,
        "PermissionTree",
        "servers",
        &content,
    )
    .into_response()
}

async fn server_permissions_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, "unknown server");
    }
    if !can_at_server(&state, &principal, Permission::PanelPermsRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.perms.read is required");
    }
    let content = permissions_content(&state, &server_id);
    render_server(
        &state,
        &identity,
        &principal,
        "PermissionTree",
        "servers",
        &server_id,
        "permissions",
        &content,
    )
    .into_response()
}

fn files_content_at(root: &std::path::Path) -> String {
    let listing = FileJail::open(root)
        .and_then(|jail| jail.list(""))
        .map(|l| l.entries)
        .unwrap_or_default();
    let rows: String = listing
        .iter()
        .map(|e| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::clean(&e.name, 128),
                html::clean(&e.kind, 16),
                e.size_bytes,
                if e.extension_allowed {
                    "allowed"
                } else {
                    "restricted"
                }
            )
        })
        .collect();
    if rows.is_empty() {
        "<tr><td colspan=\"4\" class=\"muted\">No files in the server data root yet.</td></tr>"
            .to_string()
    } else {
        rows
    }
}

fn legacy_files_root(state: &AppState) -> std::path::PathBuf {
    state.server_dir("smp-main")
}

fn files_content(state: &AppState) -> String {
    let rows = files_content_at(&legacy_files_root(state));
    format!(
        "<header class=\"page-head\"><h1>File Browser</h1><p class=\"muted\">Sandboxed to the server data root; traversal, symlink escapes, NUL bytes and disallowed extensions are rejected.</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Root listing</h2></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Name</th><th scope=\"col\">Kind</th><th scope=\"col\">Size</th><th scope=\"col\">Extensions</th></tr></thead><tbody>{rows}</tbody></table></div></section>"
    )
}

async fn files_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_server(&state, &principal, Permission::PanelFilesRead, "smp-main") {
        return forbidden_page(&state, &identity, "panel.files.read is required");
    }
    let content = files_content(&state);
    render(
        &state,
        &identity,
        &principal,
        "File Browser",
        "servers",
        &content,
    )
    .into_response()
}

async fn server_files_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, "unknown server");
    }
    if !can_at_server(&state, &principal, Permission::PanelFilesRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.files.read is required");
    }
    let root = state.server_dir(&server_id);
    let _ = std::fs::create_dir_all(&root);
    let rows = files_content_at(&root);
    let can_write = can_at_server(&state, &principal, Permission::PanelFilesWrite, &server_id);
    let editor = if can_write {
        let mut open = action_form_open(
            "form-grid",
            "files.panel",
            "write",
            "file_write",
            &server_id,
            1,
            Some(&json!({
                "kind": "file",
                "server_id": server_id,
                "path": ""
            })),
            Some(&json!({ "content_b64": "" })),
            "required",
            Some("Save file into this server's data root?"),
            None,
        );
        // target path is derived from the path field in app.js
        open = open.replace(
            "data-action-form",
            "data-action-form data-target-path-field=\"path\"",
        );
        format!(
            "{open}\
<div class=\"field\"><label>Relative path <input name=\"path\" maxlength=\"512\" placeholder=\"config/paper.toml\" required></label></div>\
<div class=\"field\"><label>File content <textarea name=\"content_b64\" data-b64-text rows=\"8\"></textarea></label></div>\
<button type=\"submit\" class=\"btn-primary\">Save file</button></form>",
        )
    } else {
        "<p class=\"muted\">Your role can read files but not write them (panel.files.write required).</p>".into()
    };
    let content = format!(
        "<header class=\"page-head\"><h1>File Browser · {sid}</h1><p class=\"muted\">Server-scoped sandbox rooted at <code>server/{sid}</code>; traversal, symlink escapes, NUL bytes and disallowed extensions are rejected.</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Server files</h2></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Name</th><th scope=\"col\">Kind</th><th scope=\"col\">Size</th><th scope=\"col\">Extensions</th></tr></thead><tbody>{rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Save / create file</h2></div>{editor}</section>",
        sid = html::esc(&server_id),
    );
    render_server(
        &state,
        &identity,
        &principal,
        "File Browser",
        "servers",
        &server_id,
        "files",
        &content,
    )
    .into_response()
}

async fn backups_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, "unknown server");
    }
    if !can_at_server(&state, &principal, Permission::PanelBackupRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.backup.read is required");
    }
    let can_execute = can_at_server(
        &state,
        &principal,
        Permission::PanelBackupExecute,
        &server_id,
    );
    let revision = state.revision_for(&format!("backups:{server_id}"));
    let mut rows = String::new();
    for backup in state
        .backups()
        .into_iter()
        .filter(|b| b.server_id == server_id)
    {
        let actions = if can_execute {
            let restore_input = json!({
                "kind": "backup_restore",
                "server_id": server_id,
                "backup_id": backup.backup_id,
                "confirm_sha256": backup.manifest_sha256,
            });
            let restore_confirm = format!(
                "Preview and restore backup {}? A pre-change snapshot and checksum verification run first.",
                backup.backup_id
            );
            let mut controls = action_button(
                "Preview & Restore",
                "btn-secondary btn-sm",
                "backup.panel",
                "restore",
                "backup_restore",
                &server_id,
                revision,
                restore_input,
                None,
                "required",
                Some(&restore_confirm),
                Some("backup_restore"),
            );
            controls.push(' ');
            if backup.pinned {
                controls.push_str(&action_button(
                    "Unpin",
                    "btn-secondary btn-sm",
                    "backup.panel",
                    "unpin",
                    "backup_unpin",
                    &server_id,
                    revision,
                    json!({"kind": "backup_unpin", "server_id": server_id, "backup_id": backup.backup_id}),
                    None,
                    "optional",
                    None,
                    None,
                ));
            } else {
                controls.push_str(&action_button(
                    "Pin",
                    "btn-secondary btn-sm",
                    "backup.panel",
                    "pin",
                    "backup_pin",
                    &server_id,
                    revision,
                    json!({"kind": "backup_pin", "server_id": server_id, "backup_id": backup.backup_id}),
                    None,
                    "optional",
                    None,
                    None,
                ));
                controls.push(' ');
                controls.push_str(&action_button(
                    "Delete",
                    "btn-danger btn-sm",
                    "backup.panel",
                    "delete",
                    "backup_delete",
                    &server_id,
                    revision,
                    json!({"kind": "backup_delete", "server_id": server_id, "backup_id": backup.backup_id}),
                    None,
                    "required",
                    Some("Delete this unpinned backup archive?"),
                    None,
                ));
            }
            format!("<td><div class=\"action-toolbar\">{controls}</div></td>")
        } else {
            "<td class=\"muted\">read-only</td>".into()
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td>{actions}</tr>",
            html::esc(&backup.backup_id),
            html::clean(backup.label.as_deref().unwrap_or("—"), 100),
            html::esc(&html::fmt_ts(backup.created_at_ms)),
            html::badge(
                if backup.status == "ready" || backup.status == "completed" || backup.status == "restored" {
                    "ok"
                } else if backup.status == "failed" {
                    "crit"
                } else {
                    "warn"
                },
                &backup.status
            ),
            html::badge(if backup.pinned { "warn" } else { "unknown" }, if backup.pinned { "pinned" } else { "unpinned" }),
            html::bytes_human(backup.size_bytes),
            html::esc(&backup.manifest_sha256),
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"8\" class=\"muted\">No backups recorded for this server yet.</td></tr>",
        );
    }
    let create_form = if can_execute {
        let mut form = action_form_open(
            "form-grid",
            "backup.panel",
            "create",
            "backup_create",
            &server_id,
            revision,
            None,
            Some(&json!({ "server_id": server_id })),
            "optional",
            None,
            None,
        );
        form.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{}\">\
<div class=\"field\"><label>Backup label (optional) <input name=\"label\" maxlength=\"128\" placeholder=\"pre-deploy\"></label></div>\
<button type=\"submit\" class=\"btn-primary\">Create Backup</button></form>",
            html::esc(&server_id)
        ));
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Create backup</h2></div>{form}<p class=\"muted\">Creates an immutable archive snapshot with a SHA-256 manifest.</p></section>"
        )
    } else {
        String::new()
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Backups · {sid}</h1><p class=\"muted\">Immutable backup archives and manifest checksums; restore verifies checksums, snapshots the pre-change state, locks the server and audits before applying. Pinned backups are protected from deletion until unpinned.</p></header>\
{create_form}\
<section class=\"card\"><div class=\"card-head\"><h2>Backup records</h2></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Backup</th><th scope=\"col\">Label</th><th scope=\"col\">Created</th><th scope=\"col\">Status</th><th scope=\"col\">Pinned</th><th scope=\"col\">Size</th><th scope=\"col\">Manifest SHA-256</th><th scope=\"col\">Actions</th></tr></thead><tbody>{rows}</tbody></table></div></section>",
        sid = html::esc(&server_id)
    );
    render_server(
        &state, &identity, &principal, "Backups", "servers", &server_id, "backups", &content,
    )
    .into_response()
}

async fn flight_board(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelRead) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let now = now_ms();
    let nodes: Vec<crate::state::NodeInfo> = state
        .nodes
        .iter()
        .filter(|n| can_read_node(&principal, &n.node_id))
        .cloned()
        .collect();
    let servers: Vec<crate::state::ServerInfo> = state
        .servers()
        .into_iter()
        .filter(|s| can_read_server(&principal, s))
        .collect();
    let mut strip = String::from("<div class=\"status-strip\">");
    for node in &nodes {
        let latest = state.latest_host(&node.node_id);
        strip.push_str(&format!(
            "<a class=\"status-chip\" href=\"/nodes/{}\">{} <strong>{}</strong><span class=\"muted\">{}</span></a>",
            html::esc(&node.node_id),
            html::badge(&node.status, &node.status),
            html::clean(&node.label, 80),
            latest
                .map(|s| format!("host {} · {}", html::fmt_ago(now, s.t_ms), node.note))
                .unwrap_or_else(|| node.note.clone())
        ));
    }
    strip.push_str("</div>");

    let min_tps = servers
        .iter()
        .filter_map(|s| state.latest_metric(&s.server_id))
        .map(|m| m.tps)
        .fold(f64::INFINITY, f64::min);
    let p95_mspt = {
        let mut vals: Vec<f64> = servers
            .iter()
            .filter_map(|s| state.latest_metric(&s.server_id))
            .map(|m| m.mspt)
            .collect();
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        vals.last().copied()
    };
    let worst_rss = servers
        .iter()
        .filter_map(|s| state.latest_metric(&s.server_id))
        .map(|m| m.rss_bytes)
        .max();
    let primary_node = nodes.first().map(|n| n.node_id.clone());
    let forecast = primary_node.as_deref().map(|n| state.host_forecast(n));
    let crashes_24h = state
        .doctor
        .iter()
        .filter(|i| i.available && now.saturating_sub(i.ts_ms) <= 24 * 3600 * 1000)
        .count();
    let min_tps_text = if min_tps.is_finite() {
        format!("{min_tps:.2}")
    } else {
        "collecting".into()
    };
    let kpi = format!(
        "<div class=\"kpi-row\">{} {} {} {} {}</div>",
        html::stat_card(
            "Network TPS (min)",
            &min_tps_text,
            if min_tps.is_finite() && min_tps < 15.0 {
                "crit"
            } else if min_tps.is_finite() && min_tps < 18.0 {
                "warn"
            } else if min_tps.is_finite() {
                "ok"
            } else {
                "unknown"
            },
            "warn < 18 · crit < 15"
        ),
        html::stat_card(
            "MSPT p95 (worst)",
            &p95_mspt
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "collecting".into()),
            if p95_mspt.is_some_and(|v| v > 50.0) {
                "crit"
            } else if p95_mspt.is_some_and(|v| v > 35.0) {
                "warn"
            } else {
                "ok"
            },
            "warn > 35ms · crit > 50ms"
        ),
        html::stat_card(
            "Worst server RSS",
            &worst_rss
                .map(html::bytes_human)
                .unwrap_or_else(|| "collecting".into()),
            "ok",
            "fixture server process"
        ),
        html::stat_card(
            "Disk-full forecast",
            &forecast
                .as_ref()
                .map(|f| match f.status.as_str() {
                    "estimated" => f
                        .days_to_full
                        .map(|d| format!("{d:.1} days"))
                        .unwrap_or_else(|| "—".into()),
                    "never_full" => "no growth".into(),
                    _ => "insufficient data".into(),
                })
                .unwrap_or_else(|| "—".into()),
            forecast
                .as_ref()
                .map(|f| if f.status == "estimated" {
                    "warn"
                } else {
                    "unknown"
                })
                .unwrap_or("unknown"),
            "EWMA slope, 24h window, needs ≥30m"
        ),
        html::stat_card(
            "Crash incidents 24h",
            &crashes_24h.to_string(),
            if crashes_24h > 0 { "warn" } else { "ok" },
            "Server Doctor parsed"
        ),
    );

    let mut server_cards = String::new();
    for s in &servers {
        server_cards.push_str(&html::server_card(
            s,
            state.latest_metric(&s.server_id),
            now,
        ));
    }
    let charts = servers
        .first()
        .map(|s| html::metrics_chart_html(&state.metrics_series(&s.server_id), now))
        .unwrap_or_else(|| "<p class=\"muted\">No servers registered yet. Panels light up after node-agent enrollment and bridge discovery.</p>".into());

    let dirs = host::dir_usage(&["/srv", "/srv/backups", "/srv/worlds", "/var/log"]);
    let mut host_blocks = String::new();
    for node in &nodes {
        let latest = state.latest_host(&node.node_id);
        let f = state.host_forecast(&node.node_id);
        let node_dirs: &[host::DirUsage] = if node.node_id == "pc-fixe" || node.node_id == "local" {
            &dirs
        } else {
            &[]
        };
        host_blocks.push_str(&format!(
            "<div class=\"host-block\"><h3><a href=\"/nodes/{id}\">{label}</a> {st}</h3>{guardian}</div>",
            id = html::esc(&node.node_id),
            label = html::clean(&node.label, 80),
            st = html::badge(&node.status, &node.status),
            guardian = html::render_host_guardian(node, latest.as_ref(), &f, node_dirs, now),
        ));
    }
    let fleet: Vec<crate::fleet::FleetNodeView> = state
        .fleet_nodes()
        .into_iter()
        .filter(|n| can_read_node(&principal, &n.node_id))
        .collect();
    let fleet_html = html::render_fleet(&fleet, now);

    let mut panel_list = String::new();
    let snapshots: Vec<crate::store::SnapshotRow> = state
        .store
        .list_snapshots()
        .into_iter()
        .filter(|snap| can_read_panel_snapshot(&state, &principal, snap))
        .collect();
    if snapshots.is_empty() {
        panel_list.push_str("<p class=\"muted\">No plugin panels received yet.</p>");
    }
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    for snap in snapshots.iter().take(6) {
        match parse_valid_descriptor(snap, &state.cfg.external_link_hosts) {
            Ok(desc) => {
                valid_count += 1;
                panel_list.push_str(&format!(
                    "<li>{} <a href=\"/panels/{}\">{}</a> <span class=\"muted\">plugin {} · rev {}</span></li>",
                    html::badge("ok", "validated"),
                    html::esc(&snap.panel_id),
                    html::clean(&desc.title, 100),
                    html::clean(&desc.plugin_id, 64),
                    desc.revision
                ));
            }
            Err(e) => {
                invalid_count += 1;
                panel_list.push_str(&format!(
                    "<li>{} <code>{}</code> <span class=\"muted\">quarantined: {}</span></li>",
                    html::badge("crit", "quarantined"),
                    html::esc(&snap.panel_id),
                    html::clean(&e, 160)
                ));
            }
        }
    }
    panel_list.push_str(&format!(
        "<p class=\"muted\">{} validated · {} quarantined · <a href=\"/panels\">all panels</a></p>",
        valid_count, invalid_count
    ));

    let content = format!(
        "<header class=\"page-head\"><h1>Flight Board</h1><p class=\"muted\">Is the network healthy, what changed, and what needs me now? Updates arrive over SSE; every view is RBAC- and scope-filtered.</p></header>\
{strip}{kpi}\
<section class=\"card\"><div class=\"card-head\"><h2>TimeSeries · TPS / MSPT / RSS</h2><span class=\"muted\">15m–24h window · live via SSE</span></div>{charts}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Servers</h2></div><div class=\"server-grid\">{server_cards}</div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Fleet Health</h2><span class=\"muted\">multi-VPS node agent heartbeats · stale snapshots stay read-only</span></div>{fleet_html}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Host &amp; Disk Guardian</h2></div>{host_blocks}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Server Doctor</h2><span class=\"muted\">offline crash parsing · read-only</span></div>{doctor}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Plugin panels</h2><span class=\"muted\">validated AdminConsoleHost snapshots</span></div><ul class=\"panel-list\">{panel_list}</ul></section>",
        doctor = html::render_server_doctor(&visible_doctor(&state, &principal, None), now),
    );
    render(
        &state,
        &identity,
        &principal,
        "Flight Board",
        "flight",
        &content,
    )
    .into_response()
}

async fn servers_index(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelRead) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let now = now_ms();
    let mut rows = String::new();
    for s in state
        .servers()
        .into_iter()
        .filter(|s| can_read_server(&principal, s))
    {
        let latest = state.latest_metric(&s.server_id);
        let node = match state.node(&s.node_id) {
            Some(node) if can_read_node(&principal, &s.node_id) => format!(
                "<a href=\"/nodes/{}\">{}</a>",
                html::esc(&node.node_id),
                html::clean(&node.label, 80)
            ),
            _ => html::clean(&s.node_id, 64),
        };
        let metrics = latest
            .map(|m| {
                format!(
                    "TPS {:.1} · MSPT {:.1} ms · RSS {}",
                    m.tps,
                    m.mspt,
                    html::bytes_human(m.rss_bytes)
                )
            })
            .unwrap_or_else(|| "collecting".into());
        rows.push_str(&format!(
            "<tr><td><a href=\"/servers/{id}\">{label}</a><br><span class=\"muted\">{id}</span></td>\
<td>{status}</td><td>{node}</td><td>{version}</td><td>{players}</td><td>{metrics}</td>\
<td><a class=\"btn-link\" href=\"/servers/{id}\">Open</a></td></tr>",
            id = html::esc(&s.server_id),
            label = html::clean(&s.label, 100),
            status = html::badge(&s.status, &s.status),
            version = html::clean(&s.version, 64),
            players = format_args!("{}/{}", s.online_players, s.max_players),
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"6\" class=\"muted\">No servers are visible in your scope.</td></tr>",
        );
    }
    let updated = html::fmt_ago(now, now);
    let content = format!(
        "<header class=\"page-head\"><h1>Servers</h1><p class=\"muted\">Fleet server index · scoped to your grants · updated {updated}</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Fleet</h2><span class=\"muted\">{} visible server(s)</span></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Server</th><th scope=\"col\">Status</th><th scope=\"col\">Node</th><th scope=\"col\">Version</th><th scope=\"col\">Players</th><th scope=\"col\">Live metrics</th><th scope=\"col\">Actions</th></tr></thead><tbody>{rows}</tbody></table></div></section>",
        state
            .servers()
            .into_iter()
            .filter(|s| can_read_server(&principal, s))
            .count()
    );
    render(
        &state, &identity, &principal, "Servers", "servers", &content,
    )
    .into_response()
}

async fn nodes_index(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelHostRead)
        && !state
            .nodes
            .iter()
            .any(|n| can_read_node(&principal, &n.node_id))
    {
        return forbidden_page(&state, &identity, "panel.host.read is required");
    }
    let now = now_ms();
    let mut rows = String::new();
    let mut visible = 0usize;
    for n in state
        .nodes
        .iter()
        .filter(|n| can_read_node(&principal, &n.node_id))
    {
        visible += 1;
        let latest = state.latest_host(&n.node_id);
        let host_line = latest
            .map(|s| {
                format!(
                    "CPU {:.1}% · RAM {} / {} · {}",
                    s.cpu_pct,
                    html::bytes_human(s.ram_used_bytes),
                    html::bytes_human(s.ram_total_bytes),
                    html::fmt_ago(now, s.t_ms)
                )
            })
            .unwrap_or_else(|| "no host snapshot yet".into());
        let server_links: String = state
            .servers()
            .into_iter()
            .filter(|s| s.node_id == n.node_id && can_read_server(&principal, s))
            .map(|s| {
                format!(
                    "<a href=\"/servers/{id}\">{label}</a>",
                    id = html::esc(&s.server_id),
                    label = html::clean(&s.label, 80)
                )
            })
            .collect::<Vec<_>>()
            .join(" · ");
        let servers_cell = if server_links.is_empty() {
            "<span class=\"muted\">no visible servers</span>".to_string()
        } else {
            server_links
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"/nodes/{id}\">{label}</a><br><span class=\"muted\">{id} · {ip}</span></td>\
<td>{status}</td><td>{note}</td><td>{host_line}</td><td>{servers_cell}</td></tr>",
            id = html::esc(&n.node_id),
            label = html::clean(&n.label, 100),
            ip = html::clean(&n.tailnet_ip, 40),
            status = html::badge(&n.status, &n.status),
            note = html::clean(&n.note, 160),
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"5\" class=\"muted\">No nodes are visible in your scope.</td></tr>",
        );
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Nodes</h1><p class=\"muted\">Fleet node index · scoped to your grants</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Fleet nodes</h2><span class=\"muted\">{visible} visible node(s)</span></div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Node</th><th scope=\"col\">Status</th><th scope=\"col\">Note</th><th scope=\"col\">Latest host</th><th scope=\"col\">Servers on node</th></tr></thead><tbody>{rows}</tbody></table></div></section>"
    );
    render(&state, &identity, &principal, "Nodes", "nodes", &content).into_response()
}

async fn node_detail(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
) -> Response {
    let Some(node) = state.node(&node_id) else {
        return not_found_page(&state, &identity, &format!("unknown node {node_id}"));
    };
    if !can_read_node(&principal, &node_id) {
        return forbidden_page(&state, &identity, "forbidden: node scope denied");
    }
    let now = now_ms();
    let latest = state.latest_host(&node_id);
    let forecast = state.host_forecast(&node_id);
    let dirs = if node_id == "pc-fixe" || node_id == "local" {
        host::dir_usage(&["/srv", "/srv/backups", "/srv/worlds", "/var/log"])
    } else {
        Vec::new()
    };
    let servers: String = state.servers()
        .into_iter()
        .filter(|s| s.node_id == node_id && can_read_server(&principal, s))
        .map(|s| {
            format!(
                "<li><a href=\"/servers/{id}\">{label}</a> {st} <span class=\"muted\">{id} · {ver}</span></li>",
                id = html::esc(&s.server_id),
                label = html::clean(&s.label, 100),
                st = html::badge(&s.status, &s.status),
                ver = html::clean(&s.version, 64)
            )
        })
        .collect();
    let content = format!(
        "<header class=\"page-head\"><h1>Node {}</h1><p>{} · {} · tailnet {}</p></header>\
<div class=\"card\">{}</div>\
<section class=\"card\"><div class=\"card-head\"><h2>Servers on this node</h2></div><ul>{servers}</ul></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Server Doctor</h2></div>{doctor}</section>",
        html::esc(&node.node_id),
        html::clean(&node.label, 120),
        html::badge(&node.status, &node.status),
        html::clean(&node.tailnet_ip, 40),
        html::render_host_guardian(node, latest.as_ref(), &forecast, &dirs, now),
        doctor =
            html::render_server_doctor(&visible_doctor_for_node(&state, &principal, &node_id), now),
    );
    render(
        &state,
        &identity,
        &principal,
        &format!("Node {}", node.node_id),
        "nodes",
        &content,
    )
    .into_response()
}

async fn server_detail(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    if !can_read_server(&principal, &server) {
        return forbidden_page(&state, &identity, "forbidden: server scope denied");
    }
    let now = now_ms();
    let series = state.metrics_series(&server_id);
    let charts = html::metrics_chart_html(&series, now);
    let players: String = state
        .players
        .get(&server_id)
        .map(|ps| {
            ps.iter()
                .map(|p| {
                    format!(
                        "<li><a href=\"/servers/{sid}/players/{pid}\">{name}</a> {} <span class=\"muted\">ping {} ms · {}</span></li>",
                        html::badge(if p.online { "ok" } else { "unknown" }, if p.online { "online" } else { "offline" }),
                        p.ping_ms,
                        html::clean(&p.ip_masked, 64),
                        sid = html::esc(&server_id),
                        pid = html::esc(&p.player_id),
                        name = html::clean(&p.name, 64),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let players = if players.is_empty() {
        "<li class=\"muted\">No players captured for this server yet.</li>".to_string()
    } else {
        players
    };
    let mut quick_links = String::new();
    if can_at_server(&state, &principal, Permission::PanelLogsRead, &server_id) {
        quick_links.push_str(&format!(
            "<a class=\"btn-link\" href=\"/servers/{sid}/console\">Live Console (SSE)</a> ",
            sid = html::esc(&server_id)
        ));
    }
    if can_at_server(&state, &principal, Permission::PanelChunksRead, &server_id) {
        quick_links.push_str(&format!(
            "<a class=\"btn-link\" href=\"/servers/{sid}/chunks\">ChunkHeatmap</a> ",
            sid = html::esc(&server_id)
        ));
    }
    if can_at_server(&state, &principal, Permission::PanelRead, &server_id) {
        quick_links.push_str(&format!(
            "<a class=\"btn-link\" href=\"/servers/{sid}/panels\">Plugin Panels</a> ",
            sid = html::esc(&server_id)
        ));
    }
    if can_at_network(&principal, Permission::PanelAuditRead) {
        quick_links.push_str("<a class=\"btn-link\" href=\"/audit\">AuditSink Timeline</a>");
    }
    if quick_links.is_empty() {
        quick_links
            .push_str("<span class=\"muted\">No additional views available in your scope.</span>");
    }
    let lifecycle = lifecycle_controls(&state, &principal, &server_id);
    let invite = invite_friends_card(&state, &principal, &server_id, &server).await;
    let plugin_snapshots_html = if can_at_server(
        &state,
        &principal,
        Permission::PanelModsRead,
        &server_id,
    ) {
        let snaps = state.store.list_plugin_snapshots(&server_id);
        let mut items = String::new();
        for snap in &snaps {
            let name = crate::plugin_catalog::lookup(&snap.plugin_id)
                .map(|m| m.name)
                .unwrap_or(snap.plugin_id.as_str());
            items.push_str(&format!(
                "<li><a href=\"/servers/{sid}/plugins/{pid}\">{name}</a> <span class=\"muted\">received {}</span></li>",
                html::esc(&html::fmt_ts(snap.received_at_ms)),
                sid = html::esc(&server_id),
                pid = html::esc(&snap.plugin_id),
                name = html::clean(name, 80),
            ));
        }
        if items.is_empty() {
            items.push_str(
                "<li class=\"muted\">No plugin snapshots ingested for this server yet.</li>",
            );
        }
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Plugin snapshots</h2><span class=\"muted\">bounded validated JSON · read-only</span></div><ul>{items}</ul></section>"
        )
    } else {
        String::new()
    };
    let content = format!(
        "<header class=\"page-head\"><h1>{label}</h1><p>{} · {}</p></header>{invite}\
<div class=\"kpi-row\">{}</div>\
<section class=\"card\"><div class=\"card-head\"><h2>Server lifecycle</h2><span class=\"muted\">reason required; stop/restart/kill are destructive step-up actions</span></div>{lifecycle}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>TPS / MSPT / RSS TimeSeries</h2></div>{charts}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Quick links</h2></div>\
<p>{quick_links}</p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Server Doctor</h2></div>{doctor}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Players</h2></div><ul>{players}</ul></section>{plugin_snapshots_html}",
        html::badge(&server.status, &server.status),
        html::clean(&server.version, 64),
        html::stat_card(
            "Online players",
            &format!("{}/{}", server.online_players, server.max_players),
            "ok",
            "read-only presence"
        ),
        label = html::clean(&server.label, 120),
        doctor =
            html::render_server_doctor(&visible_doctor(&state, &principal, Some(&server_id)), now),
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Server {}", server.label),
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

async fn console_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    if !can_at_server(&state, &principal, Permission::PanelLogsRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.logs.read is required");
    }
    state.sync_live_logs(&server_id);
    let logs = state.store.logs_after(&server_id, 0, 200);
    let last_seq = logs.iter().map(|l| l.seq).max().unwrap_or(0);
    let mut lines = String::new();
    for l in &logs {
        lines.push_str(&format!(
            "<span class=\"log-line log-{}\"><span class=\"log-seq\">{}</span><span class=\"log-ts\">{}</span><span class=\"log-src\">[{}]</span> {}</span>\n",
            html::esc(&l.level),
            l.seq,
            html::esc(&html::fmt_ts(l.ts_ms)),
            html::clean(&l.source, 64),
            html::clean(&l.message, 2048)
        ));
    }
    let can_write = can_at_server(
        &state,
        &principal,
        Permission::PanelConsoleWrite,
        &server_id,
    );
    let console_form = if can_write {
        let rev = state.revision_for(&format!("console:{server_id}"));
        let mut form = action_form_open(
            "form-grid",
            "console.panel",
            "command",
            "console_command",
            &server_id,
            rev,
            None,
            None,
            "required",
            Some("Dispatch this console command to the server?"),
            None,
        );
        form.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<div class=\"field\"><label>Console command <input name=\"command\" maxlength=\"512\" placeholder=\"say Hello Sunrise\" required></label></div>\
<button type=\"submit\" class=\"btn-primary\">Send command</button></form>\
<p class=\"muted\">Commands are validated server-side (no CR/LF/NUL/control characters), audited before dispatch, and never executed through a shell.</p>",
            sid = html::esc(&server_id)
        ));
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Console Command</h2><span class=\"muted\">panel.console.write · audited</span></div>{form}</section>"
        )
    } else {
        "<section class=\"card\"><div class=\"card-head\"><h2>Console Command</h2></div><p class=\"muted\">Panel.console.write is required to send console commands.</p></section>".into()
    };
    let lifecycle = lifecycle_controls(&state, &principal, &server_id);
    let content = format!(
        "<header class=\"page-head\"><h1>Live Console · {label}</h1><p class=\"muted\">Live log tail over SSE (<code>/api/v1/servers/{sid}/logs/stream</code>) with session/Origin/CSRF binding.</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Server lifecycle</h2></div>{lifecycle}</section>\
{console_form}\
<section class=\"card\"><div class=\"card-head\"><h2>Console output</h2>{}<span class=\"muted\" data-live=\"stream-state\">SSE connecting…</span></div>\
<pre id=\"console-log\" class=\"logfeed\" tabindex=\"0\" data-stream=\"/api/v1/servers/{sid}/logs/stream?after_seq={last_seq}\">{lines}</pre></section>",
        html::badge("ok", "live console"),
        label = html::clean(&server.label, 120),
        sid = html::esc(&server_id),
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Console {}", server.label),
        "servers",
        &server_id,
        "console",
        &content,
    )
    .into_response()
}

async fn chunks_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    }
    if !can_at_server(&state, &principal, Permission::PanelChunksRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.chunks.read is required");
    }
    let body = match state.censuses.get(&server_id) {
        Some(census) => match crate::world::heatmap_widget(census) {
            Ok(h) => format!(
                "{}<p><a class=\"btn-link\" href=\"/servers/{}/chunks/3/-2\">Open hot chunk report (3, -2)</a></p>",
                html::heatmap_table_html(&h, &server_id),
                html::esc(&server_id)
            ),
            Err(e) => format!("<p class=\"muted\">heatmap unavailable: {}</p>", html::clean(&e, 200)),
        },
        None => "<p class=\"muted\">No chunk census captured yet. Unknown is shown as no data, never as zero.</p>".into(),
    };
    let content = format!(
        "<header class=\"page-head\"><h1>ChunkHeatmap</h1><p class=\"muted\">Server {} · radius 8 · read-only census</p></header>\
<section class=\"card\">{body}</section>",
        html::esc(&server_id)
    );
    render_server(
        &state,
        &identity,
        &principal,
        "ChunkHeatmap",
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

async fn chunk_report_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path((server_id, cx, cz)): Path<(String, i32, i32)>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    }
    if !can_at_server(&state, &principal, Permission::PanelChunksRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.chunks.read is required");
    }
    let Some(census) = state.censuses.get(&server_id) else {
        return not_found_page(&state, &identity, "no census for server");
    };
    let Some(report) = census.report(cx, cz) else {
        return not_found_page(&state, &identity, "chunk not loaded / no data");
    };
    let table = |title: &str, rows: &[(String, u32)]| -> String {
        let body: String = rows
            .iter()
            .map(|(k, v)| format!("<tr><td>{}</td><td>{}</td></tr>", html::clean(k, 80), v))
            .collect();
        let body = if body.is_empty() {
            "<tr><td colspan=\"2\" class=\"muted\">No entries recorded.</td></tr>".to_string()
        } else {
            body
        };
        format!(
            "<h3>{}</h3><table class=\"data-table\"><thead><tr><th scope=\"col\">Type</th><th scope=\"col\">Count</th></tr></thead><tbody>{body}</tbody></table>",
            html::clean(title, 80)
        )
    };
    let content = format!(
        "<header class=\"page-head\"><h1>ChunkReport · ({cx}, {cz})</h1><p class=\"muted\">{} · server {} · captured {}</p></header>\
<section class=\"card\"><h2>Summary</h2><dl class=\"kv\">\
<dt>Loaded</dt><dd>{}</dd><dt>Forced</dt><dd>{}</dd>\
<dt>Entities</dt><dd><strong>{}</strong></dd><dt>Block entities</dt><dd><strong>{}</strong></dd>\
<dt>Tickets</dt><dd><strong>{}</strong></dd><dt>Players</dt><dd><strong>{}</strong></dd></dl></section>\
<section class=\"card\">{}{}{}<p><a href=\"/servers/{sid}/chunks\">Back to heatmap</a></p></section>",
        html::clean(&report.dimension, 128),
        html::esc(&server_id),
        html::esc(&html::fmt_ts(report.captured_at_ms)),
        if report.loaded {
            "loaded"
        } else {
            "not loaded"
        },
        if report.forced { "yes" } else { "no" },
        report.entities,
        report.block_entities,
        report.tickets,
        report.players,
        table("Entity breakdown", &report.entity_breakdown),
        table("Block entity breakdown", &report.block_entity_breakdown),
        table("Ticket breakdown", &report.ticket_breakdown),
        sid = html::esc(&server_id),
    );
    render_server(
        &state,
        &identity,
        &principal,
        "ChunkReport",
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

#[derive(Deserialize)]
struct PlayerQuery {
    tab: Option<String>,
}

async fn player_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path((server_id, player_id)): Path<(String, String)>,
    Query(q): Query<PlayerQuery>,
) -> Response {
    if !state.players.contains_key(&server_id) {
        return not_found_page(&state, &identity, "unknown server");
    }
    if !is_dev_loopback(&principal)
        && !can_at_server(&state, &principal, Permission::PanelPlayersRead, &server_id)
    {
        return forbidden_page(&state, &identity, "panel.players.read is required");
    }
    let Some(players) = state.players.get(&server_id) else {
        return not_found_page(&state, &identity, "unknown server");
    };
    let Some(player) = players.iter().find(|p| p.player_id == player_id) else {
        return not_found_page(&state, &identity, "unknown player");
    };
    let now = now_ms();
    let allow_unmasked = state.has_unmask_permission(&principal, &server_id);
    let invs = state
        .inventories
        .get(&(server_id.clone(), player_id.clone()));
    let selected = q.tab.as_deref().unwrap_or("inventory");
    let tabs = invs
        .map(|list| {
            let mut out =
                String::from("<nav class=\"subtabs\" aria-label=\"Inventory containers\">");
            for (label, grid) in list {
                let key = grid.common.id.as_str();
                let cls = if key == selected {
                    "btn-link is-active"
                } else {
                    "btn-link"
                };
                out.push_str(&format!(
                    "<a class=\"{cls}\" href=\"/servers/{}/players/{}?tab={}\">{}</a>",
                    html::esc(&server_id),
                    html::esc(&player_id),
                    html::esc(key),
                    html::clean(label, 80)
                ));
            }
            out.push_str("</nav>");
            out
        })
        .unwrap_or_default();
    let grid_html = match invs.and_then(|list| {
        list.iter()
            .find(|(_, g)| g.common.id == selected)
            .or_else(|| list.first())
    }) {
        Some((_, grid)) => html::inventory_grid_html(grid),
        None => "<p class=\"muted\">No inventory snapshot available for this player.</p>".into(),
    };
    let view = state.player360(&server_id, &player_id, allow_unmasked);
    let ip_display = match view.as_ref().and_then(|v| v.ip_unmasked.as_deref()) {
        Some(ip) => format!(
            "{} {}",
            html::esc(ip),
            html::badge("warn", "unmasked · audited")
        ),
        None => html::clean(&player.ip_masked, 64),
    };
    let mut linked = String::new();
    if let Some(v) = &view {
        linked.push_str(&format!(
            "<p>Punishments: <strong>{}</strong> · Reports: <strong>{}</strong> · Anti-cheat groups: <strong>{}</strong></p>",
            v.punishments.len(),
            v.reports.len(),
            v.anticheat_groups.len()
        ));
        if !v.coreprotect.is_empty() {
            linked.push_str("<h3>CoreProtect summary</h3><ul>");
            for c in &v.coreprotect {
                linked.push_str(&format!(
                    "<li>{} · actions 24h {} · placed {} · broken {} · containers {}</li>",
                    html::clean(&c.summary, 200),
                    c.actions_24h,
                    c.blocks_placed,
                    c.blocks_broken,
                    c.containers_accessed
                ));
            }
            linked.push_str("</ul>");
        }
        if !v.economy_accounts.is_empty() || !v.economy_transfers.is_empty() {
            linked.push_str("<h3>Economy</h3><ul>");
            for a in &v.economy_accounts {
                linked.push_str(&format!(
                    "<li>Balance <strong>{}</strong> (last tx {})</li>",
                    a.balance,
                    html::esc(&html::fmt_ago(now, a.last_tx_ms))
                ));
            }
            for t in v.economy_transfers.iter().take(10) {
                linked.push_str(&format!(
                    "<li>Transfer {} {} → {} ({})</li>",
                    t.amount,
                    html::esc(&t.from_player_id),
                    html::esc(&t.to_player_id),
                    html::clean(&t.kind, 32)
                ));
            }
            linked.push_str("</ul>");
        }
        if !v.reports.is_empty() {
            linked.push_str("<h3>Reports</h3><ul>");
            for r in &v.reports {
                linked.push_str(&format!(
                    "<li><a href=\"/reports/{}\">{}</a> · {} · {}</li>",
                    html::esc(&r.report_id),
                    html::esc(&r.report_id),
                    html::clean(&r.category, 32),
                    html::esc(r.state.as_str())
                ));
            }
            linked.push_str("</ul>");
        }
        if !v.anticheat_groups.is_empty() {
            linked.push_str("<h3>Anti-cheat</h3><ul>");
            for g in &v.anticheat_groups {
                linked.push_str(&format!(
                    "<li>{} × {} · verdict {}</li>",
                    html::clean(&g.check, 64),
                    g.count,
                    html::esc(
                        &g.verdict
                            .map(|x| x.as_str().to_string())
                            .unwrap_or_else(|| "unreviewed".into())
                    )
                ));
            }
            linked.push_str("</ul>");
        }
        if !v.evidence.is_empty() {
            linked.push_str("<h3>Evidence</h3><ul>");
            for ev in &v.evidence {
                linked.push_str(&format!(
                    "<li><a href=\"{}\">{}</a> · <code>{}</code></li>",
                    html::esc(&ev.viewer_href),
                    html::esc(&ev.id),
                    html::esc(&ev.sha256[..ev.sha256.len().min(16)])
                ));
            }
            linked.push_str("</ul>");
        }
        if !v.timeline.is_empty() {
            linked.push_str("<h3>Timeline</h3><ul>");
            for item in v.timeline.iter().take(25) {
                linked.push_str(&format!(
                    "<li>{} · {} · {}</li>",
                    html::esc(&html::fmt_ago(now, item.ts_ms)),
                    html::clean(&item.kind, 32),
                    html::clean(&item.summary, 200)
                ));
            }
            linked.push_str("</ul>");
        }
    }
    let mut controls = String::new();
    if allow_unmasked {
        let unmask_rev = state.revision_for(&format!("player_unmask:{server_id}:{player_id}"));
        controls.push_str(&action_button(
            "Unmask IP",
            "btn-danger btn-sm",
            "players.panel",
            "unmask",
            "player_ip_unmask",
            &server_id,
            unmask_rev,
            json!({"kind": "player_ip_unmask", "server_id": server_id, "player_id": player_id}),
            Some(json!({"kind": "server", "server_id": server_id})),
            "required",
            Some("Reveal and audit this player's IP address?"),
            None,
        ));
    }
    let ptarget = json!({
        "kind": "player",
        "server_id": server_id,
        "player_id": player_id,
    });
    for (label, op, perm, ability, duration, class) in [
        (
            "Warn",
            "warn",
            Permission::PanelModerationKick,
            "moderation_warn",
            None,
            "btn-secondary btn-sm",
        ),
        (
            "Kick",
            "kick",
            Permission::PanelModerationKick,
            "moderation_kick",
            None,
            "btn-secondary btn-sm",
        ),
        (
            "Mute",
            "mute",
            Permission::PanelModerationMute,
            "moderation_mute",
            Some(600u32),
            "btn-secondary btn-sm",
        ),
        (
            "Tempban",
            "tempban",
            Permission::PanelModerationBan,
            "moderation_tempban",
            Some(3600u32),
            "btn-danger btn-sm",
        ),
        (
            "Ban",
            "ban",
            Permission::PanelModerationBan,
            "moderation_ban",
            None,
            "btn-danger btn-sm",
        ),
    ] {
        if can_at_server(&state, &principal, perm, &server_id) {
            controls.push(' ');
            controls.push_str(&action_button(
                &format!("Punish · {label}"),
                class,
                "moderation.panel",
                "moderate",
                ability,
                &server_id,
                state.revision_for(&format!("moderation:{server_id}")),
                json!({
                    "kind": "moderation",
                    "player_id": player_id,
                    "op": op,
                    "duration_secs": duration,
                }),
                Some(ptarget.clone()),
                "required",
                Some("Apply this moderation punishment?"),
                None,
            ));
        }
    }
    let controls_section = if controls.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Player controls</h2></div><div class=\"action-toolbar\">{controls}</div></section>"
        )
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Player 360 · {}</h1><p class=\"muted\">profile and inventory evidence</p></header>\
{controls_section}\
<section class=\"card\"><dl class=\"kv\">\
<dt>Name</dt><dd>{}</dd><dt>UUID</dt><dd><code>{}</code></dd>\
<dt>Status</dt><dd>{}</dd><dt>Last seen</dt><dd>{}</dd>\
<dt>Playtime</dt><dd>{}</dd><dt>Ping</dt><dd>{} ms</dd>\
<dt>IP</dt><dd>{}</dd><dt>Operator</dt><dd>{}</dd></dl></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Unified case profile</h2></div>{linked}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>InventoryGrid</h2>{}</div>{tabs}{grid_html}</section>",
        html::clean(&player.name, 64),
        html::clean(&player.name, 64),
        html::esc(&player.player_id),
        html::badge(
            if player.online { "ok" } else { "unknown" },
            if player.online { "online" } else { "offline" }
        ),
        html::esc(&html::fmt_ago(now, player.last_seen_ms)),
        html::fmt_duration(player.playtime_secs),
        player.ping_ms,
        ip_display,
        if player.operator { "yes" } else { "no" },
        html::badge("unknown", "read-only snapshot"),
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Player {}", player.name),
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

fn parse_valid_descriptor(
    snap: &crate::store::SnapshotRow,
    allowed_external: &[String],
) -> Result<PanelDescriptor, String> {
    if snap.json.len() > 1024 * 1024 {
        return Err("panel snapshot exceeds 1 MiB cap".into());
    }
    let desc: PanelDescriptor =
        serde_json::from_str(&snap.json).map_err(|e| format!("wire parse: {e}"))?;
    wire::validate_descriptor(&desc, allowed_external)?;
    Ok(desc)
}

async fn panels_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelRead) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let snapshots: Vec<crate::store::SnapshotRow> = state
        .store
        .list_snapshots()
        .into_iter()
        .filter(|snap| can_read_panel_snapshot(&state, &principal, snap))
        .collect();
    let mut items = String::new();
    for snap in &snapshots {
        match parse_valid_descriptor(snap, &state.cfg.external_link_hosts) {
            Ok(desc) => items.push_str(&format!(
                "<li class=\"panel-list-item\">{} <a href=\"/panels/{id}\">{title}</a> <span class=\"muted\">plugin {plugin} · rev {rev} · generated {ts}</span></li>",
                html::badge("ok", "validated"),
                id = html::esc(&desc.panel_id),
                title = html::clean(&desc.title, 128),
                plugin = html::clean(&desc.plugin_id, 64),
                rev = desc.revision,
                ts = html::esc(&html::fmt_ts(desc.generated_at_ms)),
            )),
            Err(e) => items.push_str(&format!(
                "<li>{}</li>",
                html::diagnostic_card(&snap.panel_id, &e)
            )),
        }
    }
    if items.is_empty() {
        items.push_str("<li class=\"muted\">No plugin panels ingested. Run <code>sunrise-panel import-panel --file descriptor.json</code> locally.</li>");
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Plugin Panels</h1><p class=\"muted\">Validated AdminConsoleHost descriptors rendered read-only. Invalid/over-cap snapshots are quarantined, never partially rendered.</p></header>\
<section class=\"card\"><ul class=\"panel-list\">{items}</ul></section>"
    );
    render(
        &state,
        &identity,
        &principal,
        "Plugin Panels",
        "panels",
        &content,
    )
    .into_response()
}

async fn server_panels_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    }
    if !can_at_server(&state, &principal, Permission::PanelRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let snapshots = state.store.list_snapshots();
    let mut items = String::new();
    for snap in &snapshots {
        if snap.server_id.as_deref() != Some(server_id.as_str()) {
            continue;
        }
        match parse_valid_descriptor(snap, &state.cfg.external_link_hosts) {
            Ok(desc) => items.push_str(&format!(
                "<li>{} <a href=\"/panels/{id}\">{title}</a> <span class=\"muted\">{plugin} · rev {rev}</span></li>",
                html::badge("ok", "validated"),
                id = html::esc(&desc.panel_id),
                title = html::clean(&desc.title, 128),
                plugin = html::clean(&desc.plugin_id, 64),
                rev = desc.revision
            )),
            Err(e) => items.push_str(&format!("<li>{}</li>", html::diagnostic_card(&snap.panel_id, &e))),
        }
    }
    if items.is_empty() {
        items.push_str("<li class=\"muted\">No panels for this server yet.</li>");
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Plugin Panels · {}</h1><p class=\"muted\">read-only</p></header>\
<section class=\"card\"><ul class=\"panel-list\">{items}</ul></section>",
        html::esc(&server_id)
    );
    render_server(
        &state,
        &identity,
        &principal,
        "Plugin Panels",
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

async fn panel_detail_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(panel_id): Path<String>,
) -> Response {
    let Some(snap) = state.store.get_snapshot(&panel_id) else {
        return not_found_page(&state, &identity, &format!("unknown panel {panel_id}"));
    };
    if !can_read_panel_snapshot(&state, &principal, &snap) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let now = now_ms();
    let content = match parse_valid_descriptor(&snap, &state.cfg.external_link_hosts) {
        Ok(desc) => {
            let server_id = match &desc.scope {
                wire::ScopeRef::Server { server_id } => server_id.clone(),
                _ => snap.server_id.clone().unwrap_or_default(),
            };
            let server_for_ctx = if server_id.is_empty() {
                "smp-main"
            } else {
                server_id.as_str()
            };
            format!(
                "<header class=\"page-head\"><h1>Panel · {}</h1><p class=\"muted\">AdminConsoleHost read-only snapshot · stale={}</p></header>{}",
                html::clean(&desc.title, 128),
                snap.received_at_ms < now.saturating_sub(60_000),
                html::render_descriptor(&desc, server_for_ctx, now)
            )
        }
        Err(e) => html::diagnostic_card(&panel_id, &e),
    };
    render(
        &state,
        &identity,
        &principal,
        &format!("Panel {panel_id}"),
        "panels",
        &content,
    )
    .into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelAuditRead) {
        return forbidden_page(&state, &identity, "panel.audit.read is required");
    }
    let now = now_ms();
    let limit = q.limit.unwrap_or(100).min(500);
    let events = state.store.list_audit(limit, None);
    let chain = match state.store.verify_audit_chain() {
        Ok(n) => html::badge("ok", &format!("hash chain verified · {n} events")),
        Err(e) => html::badge("crit", &format!("chain broken: {e}")),
    };
    let mut rows = String::new();
    for ev in &events {
        rows.push_str(&format!(
            "<tr><td>{}</td><td><a href=\"/audit/{id}\">{kind}</a></td><td>{summary}</td><td>{actor}</td><td><code>{hash}</code></td></tr>",
            html::esc(&html::fmt_ts(ev.ts_ms)),
            id = html::esc(&ev.event_id),
            kind = html::clean(&ev.action_kind, 64),
            summary = html::clean(&ev.summary, 256),
            actor = html::clean(&ev.actor, 120),
            hash = html::esc(&format!("{}…", &ev.hash[..16.min(ev.hash.len())])),
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"5\" class=\"muted\">No audit events recorded yet.</td></tr>",
        );
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Audit Log</h1><p class=\"muted\">AuditSink JSONL mirror · hash-chained · read-only timeline</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Timeline</h2>{chain}</div>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Time</th><th scope=\"col\">Kind</th><th scope=\"col\">Summary</th><th scope=\"col\">Actor</th><th scope=\"col\">Hash</th></tr></thead><tbody>{rows}</tbody></table></div>\
<p class=\"muted\">Showing up to {limit} newest events · server time {}</p></section>",
        html::esc(&html::fmt_ts(now))
    );
    render(
        &state,
        &identity,
        &principal,
        "Audit Log",
        "audit",
        &content,
    )
    .into_response()
}

async fn audit_detail_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(event_id): Path<String>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelAuditRead) {
        return forbidden_page(&state, &identity, "panel.audit.read is required");
    }
    let Some(ev) = state.store.get_audit(&event_id) else {
        return not_found_page(&state, &identity, "unknown audit event");
    };
    let payload = serde_json::from_str::<serde_json::Value>(&ev.payload)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| ev.payload.clone());
    let content = format!(
        "<header class=\"page-head\"><h1>Audit event {}</h1><p class=\"muted\">{}</p></header>\
<section class=\"card\"><dl class=\"kv\">\
<dt>Event ID</dt><dd><code>{}</code></dd><dt>Timestamp</dt><dd>{}</dd>\
<dt>Actor</dt><dd>{}</dd><dt>Kind</dt><dd>{}</dd><dt>Target</dt><dd>{}</dd>\
<dt>Before SHA-256</dt><dd><code>{}</code></dd><dt>After SHA-256</dt><dd><code>{}</code></dd>\
<dt>Prev hash</dt><dd><code>{}</code></dd><dt>Hash</dt><dd><code>{}</code></dd></dl>\
<h3>Summary</h3><p>{}</p><h3>Payload</h3><pre class=\"logfeed\">{}</pre>\
<p><a href=\"/audit\">Back to audit timeline</a></p></section>",
        html::clean(&ev.action_kind, 64),
        html::esc(&html::fmt_ts(ev.ts_ms)),
        html::esc(&ev.event_id),
        html::esc(&html::fmt_ts(ev.ts_ms)),
        html::clean(&ev.actor, 120),
        html::clean(&ev.action_kind, 64),
        html::clean(ev.target.as_deref().unwrap_or("—"), 128),
        html::esc(ev.before_sha256.as_deref().unwrap_or("—")),
        html::esc(ev.after_sha256.as_deref().unwrap_or("—")),
        html::esc(&ev.prev_hash),
        html::esc(&ev.hash),
        html::clean(&ev.summary, 256),
        html::clean(&payload, 4096)
    );
    render(
        &state,
        &identity,
        &principal,
        "Audit event",
        "audit",
        &content,
    )
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct PluginCatalogQuery {
    q: Option<String>,
    category: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

async fn plugins_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<PluginCatalogQuery>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelModsRead) {
        return forbidden_page(&state, &identity, "panel.mods.read is required");
    }
    let catalog = state.catalog_entries();
    let snapshots = state.store.list_snapshots();
    let pinned = state.catalog_entries();
    let needle = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);
    let selected_category = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("");
    let selected_status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| matches!(*s, "installed" | "available"))
        .unwrap_or("");
    let mut category_options = String::from("<option value=\"\">All categories</option>");
    for category in crate::plugin_catalog::categories() {
        let selected = if category == selected_category {
            " selected"
        } else {
            ""
        };
        category_options.push_str(&format!(
            "<option value=\"{}\"{selected}>{}</option>",
            html::esc(category),
            html::esc(category)
        ));
    }
    let mut rows = String::new();
    for meta in crate::plugin_catalog::PLUGINS {
        if !selected_category.is_empty() && !meta.categories.contains(&selected_category) {
            continue;
        }
        if let Some(q) = &needle {
            let haystack = format!(
                "{} {} {} {}",
                meta.id,
                meta.name,
                meta.description,
                meta.categories.join(" ")
            )
            .to_ascii_lowercase();
            if !haystack.contains(q) {
                continue;
            }
        }
        let installed = snapshots.iter().any(|s| s.plugin_id == meta.id)
            || catalog
                .iter()
                .any(|c| c.canonical_id == crate::mods::canonical_mod_id(meta.id) && c.installed);
        if selected_status == "installed" && !installed {
            continue;
        }
        if selected_status == "available" && installed {
            continue;
        }
        let catalog_entry = catalog
            .iter()
            .find(|c| c.canonical_id == crate::mods::canonical_mod_id(meta.id));
        let pinned_entry = pinned
            .iter()
            .find(|p| p.canonical_id == crate::mods::canonical_mod_id(meta.id));
        let installed_on = catalog_entry
            .map(|c| c.installed_servers.join(", "))
            .unwrap_or_default();
        let state_badge = if installed {
            let suffix = if installed_on.is_empty() {
                String::new()
            } else {
                format!(" · {}", html::clean(&installed_on, 120))
            };
            format!(
                "{}<span class=\"muted\">{}</span>",
                html::badge("ok", "installed"),
                suffix
            )
        } else if meta.id == "sunrise-panel"
            || meta.id == "sunrise-sdk-bridge"
            || meta.id == "sunrise-node-agent"
        {
            html::badge("ok", "platform component").to_string()
        } else {
            html::badge("unknown", "available · not installed").to_string()
        };
        let release = if let Some(c) = pinned_entry {
            format!(
                "{} · <code>{}</code>",
                html::clean(&c.version, 32),
                html::esc(&c.sha256)
            )
        } else if let Some(c) = catalog_entry {
            format!(
                "{} · <code>{}</code>",
                html::clean(&c.version, 32),
                html::esc(&c.sha256)
            )
        } else {
            "—".into()
        };
        let category_badges = meta
            .categories
            .iter()
            .map(|c| html::badge("unknown", c))
            .collect::<Vec<_>>()
            .join(" ");
        let snapshot_badge = if meta.panel_snapshot {
            html::badge("ok", "panel snapshot")
        } else {
            html::badge("unknown", "no snapshot")
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}<br><span class=\"muted\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html::esc(meta.id),
            html::clean(meta.name, 80),
            html::clean(meta.description, 140),
            category_badges,
            snapshot_badge,
            release,
            state_badge
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"5\" class=\"muted\">No catalog entries match these filters.</td></tr>",
        );
    }
    let installed = state.global_installed_mods();
    let installed_rows: String = if installed.is_empty() {
        "<p class=\"muted\">No server mods installed yet.</p>".into()
    } else {
        let mut out = String::from("<ul>");
        for (server_id, record) in installed {
            let pending = state
                .mutations
                .lock()
                .unwrap()
                .mods_pending_restart(&server_id);
            out.push_str(&format!(
                "<li><a href=\"/servers/{sid}/mods\">{mid}</a> on {sid} · {} · {} · {}</li>",
                html::clean(&record.version, 32),
                html::badge(
                    if record.provenance == crate::mods::ModProvenance::Catalog {
                        "ok"
                    } else {
                        "warn"
                    },
                    record.provenance.as_str()
                ),
                if pending {
                    html::badge("warn", "pending restart")
                } else {
                    html::badge("ok", "applied")
                },
                sid = html::esc(&server_id),
                mid = html::esc(&record.mod_id),
            ));
        }
        out.push_str("</ul>");
        out
    };
    let content = format!(
        "<header class=\"page-head\"><h1>43-plugin catalog</h1><p class=\"muted\">Pinned catalog SHA-256 availability matrix with categories, panel snapshot metadata and per-server .smod install state. Unknown/absent plugins are shown honestly.</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Pinned catalog</h2></div>\
<form class=\"catalog-filter\" method=\"get\" action=\"/plugins\">\
<input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search plugins\" aria-label=\"Search plugins\">\
<select name=\"category\" aria-label=\"Filter by category\">{}</select>\
<select name=\"status\" aria-label=\"Filter by install status\">\
<option value=\"\">All statuses</option>\
<option value=\"installed\"{}>Installed</option>\
<option value=\"available\"{}>Available</option></select>\
<button type=\"submit\" class=\"btn-secondary\">Filter</button></form>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Plugin ID</th><th scope=\"col\">Name</th><th scope=\"col\">Categories</th><th scope=\"col\">Panel snapshot</th><th scope=\"col\">Pinned release</th><th scope=\"col\">Availability</th></tr></thead><tbody>{rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Installed .smods</h2></div>{installed_rows}</section>",
        html::esc(query.q.as_deref().unwrap_or("")),
        category_options,
        if selected_status == "installed" {
            " selected"
        } else {
            ""
        },
        if selected_status == "available" {
            " selected"
        } else {
            ""
        },
    );
    render(
        &state,
        &identity,
        &principal,
        "Plugin catalog",
        "plugins",
        &content,
    )
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct PinnedCatalogApiQuery {
    q: Option<String>,
    category: Option<String>,
    status: Option<String>,
    server_id: Option<String>,
}

async fn api_plugins_catalog(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<PinnedCatalogApiQuery>,
) -> Response {
    let server_id = query
        .server_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(sid) = &server_id {
        if state.server(sid).is_none() {
            return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
        }
        if let Err(res) =
            require_server_permission(&state, &principal, Permission::PanelModsRead, sid)
        {
            return res;
        }
    } else if !can_at_network(&principal, Permission::PanelModsRead) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.mods.read is required",
        );
    }
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    if !matches!(status, "all" | "installed" | "available") {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "status must be all, installed or available",
        );
    }
    let needle = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);
    let selected_category = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("");
    let entries = state.catalog_entries();
    let total = entries.len();
    let mut plugins: Vec<Value> = Vec::new();
    let mut available_categories: Vec<String> = Vec::new();
    for entry in &entries {
        for c in &entry.categories {
            if !available_categories.contains(c) {
                available_categories.push(c.clone());
            }
        }
        if !available_categories.contains(&entry.category) && !entry.category.is_empty() {
            available_categories.push(entry.category.clone());
        }
    }
    available_categories.sort();
    for entry in &entries {
        if !selected_category.is_empty()
            && !entry.categories.iter().any(|c| c == selected_category)
            && entry.category != selected_category
        {
            continue;
        }
        if let Some(q) = &needle {
            let haystack = format!(
                "{} {} {} {} {}",
                entry.id,
                entry.name,
                entry.description,
                entry.category,
                entry.categories.join(" ")
            )
            .to_ascii_lowercase();
            if !haystack.contains(q) {
                continue;
            }
        }
        let installed_for_scope = server_id.as_ref().map_or(entry.installed, |sid| {
            entry.installed_servers.iter().any(|s| s == sid)
        });
        if status == "installed" && !installed_for_scope {
            continue;
        }
        if status == "available" && installed_for_scope {
            continue;
        }
        plugins.push(json!({
            "id": entry.id,
            "canonical_id": entry.canonical_id,
            "name": entry.name,
            "version": entry.version,
            "sha256": entry.sha256,
            "api": entry.api,
            "category": entry.category,
            "categories": entry.categories,
            "description": entry.description,
            "panel_snapshot": entry.panel_snapshot,
            "installed": installed_for_scope,
            "installed_servers": entry.installed_servers,
        }));
    }
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "total": total,
            "count": plugins.len(),
            "categories": available_categories,
            "query": {
                "q": query.q.as_deref().unwrap_or("").trim(),
                "category": selected_category,
                "status": status,
                "server_id": server_id,
            },
            "plugins": plugins,
        })),
    )
        .into_response()
}

async fn plugin_snapshot_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path((server_id, plugin_id)): Path<(String, String)>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    let _ = server;
    if !can_at_server(&state, &principal, Permission::PanelModsRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.mods.read is required");
    }
    let Some(meta) = crate::plugin_catalog::lookup(&plugin_id) else {
        return not_found_page(&state, &identity, &format!("unknown plugin {plugin_id}"));
    };
    let Some(row) = state.store.get_plugin_snapshot(&server_id, &plugin_id) else {
        return not_found_page(
            &state,
            &identity,
            &format!("no snapshot for {plugin_id} on {server_id}"),
        );
    };
    let body = match plugin_snapshots::validate_stored_snapshot(&plugin_id, &row.json) {
        Ok(snapshot) => {
            let mut rows = String::new();
            for (key, value) in plugin_snapshots::snapshot_fields(&snapshot) {
                rows.push_str(&format!(
                    "<tr><th scope=\"row\">{}</th><td>{}</td></tr>",
                    html::clean(&key, 64),
                    html::clean(&value, 256)
                ));
            }
            format!(
                "<p class=\"muted\">Validated schema v{} · received {}</p><div class=\"table-scroll\"><table class=\"data-table\"><tbody>{rows}</tbody></table></div>",
                snapshot.schema_version,
                html::esc(&html::fmt_ts(row.received_at_ms))
            )
        }
        Err(err) => format!(
            "<div class=\"diagnostic-card\"><h2>Snapshot quarantined</h2><p>{}</p></div>",
            html::clean(&err.message, 200)
        ),
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Plugin snapshot · {name}</h1><p class=\"muted\">{id} on {sid} · read-only bounded ingestion</p></header>\
<section class=\"card\">{body}</section>",
        name = html::clean(meta.name, 80),
        id = html::esc(&plugin_id),
        sid = html::esc(&server_id),
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Plugin snapshot {}", plugin_id),
        "servers",
        &server_id,
        "overview",
        &content,
    )
    .into_response()
}

async fn api_plugin_snapshot_get(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((server_id, plugin_id)): Path<(String, String)>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if require_server_permission(&state, &principal, Permission::PanelModsRead, &server_id).is_err()
    {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.mods.read is required",
        );
    }
    if !crate::plugin_catalog::is_snapshot_plugin(&plugin_id) {
        return api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "unknown snapshot plugin",
        );
    }
    let Some(row) = state.store.get_plugin_snapshot(&server_id, &plugin_id) else {
        return api_error(StatusCode::NOT_FOUND, "not_found", "snapshot not found");
    };
    match plugin_snapshots::validate_stored_snapshot(&plugin_id, &row.json) {
        Ok(snapshot) => (
            StatusCode::OK,
            Json(json!({
                "schema_version": 1,
                "server_id": server_id,
                "plugin_id": plugin_id,
                "received_at_ms": row.received_at_ms,
                "snapshot": snapshot,
            })),
        )
            .into_response(),
        Err(err) => api_error(StatusCode::BAD_REQUEST, err.code, &err.message),
    }
}

async fn api_plugin_snapshot_ingest(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((server_id, plugin_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelModsManage, &server_id)
    {
        return res;
    }
    if !crate::plugin_catalog::is_snapshot_plugin(&plugin_id) {
        return api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "unknown snapshot plugin",
        );
    }
    if body.len() > plugin_snapshots::MAX_SNAPSHOT_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "snapshot exceeds the 64 KiB payload cap",
        );
    }
    let raw = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_snapshot",
                "snapshot body must be UTF-8 JSON",
            );
        }
    };
    let snapshot = match plugin_snapshots::parse_plugin_snapshot(&plugin_id, raw) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            return api_error(
                StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
                err.code,
                &err.message,
            );
        }
    };
    let canonical = match serde_json::to_string(&snapshot) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_snapshot",
                "snapshot normalization failed",
            );
        }
    };
    if let Err(err) = state
        .store
        .upsert_plugin_snapshot(&server_id, &plugin_id, &canonical)
    {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", &err);
    }
    let _ = state.store.append_audit(
        &principal.actor_id,
        "plugin.snapshot.ingest",
        &format!("ingested {plugin_id} snapshot for {server_id}"),
        Some(&format!("server:{server_id}/plugin:{plugin_id}")),
        None,
        None,
        &json!({ "server_id": server_id, "plugin_id": plugin_id }).to_string(),
    );
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "ok": true,
            "server_id": server_id,
            "plugin_id": plugin_id,
        })),
    )
        .into_response()
}

async fn mods_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(catalog_query): Query<CatalogQuery>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    if !can_at_server(&state, &principal, Permission::PanelModsRead, &server_id) {
        return forbidden_page(&state, &identity, "panel.mods.read is required");
    }
    let can_manage = can_at_server(&state, &principal, Permission::PanelModsManage, &server_id);
    let revision = state.revision_for(&format!("mods:{server_id}"));
    let view = state.mods_view(&server_id);
    let pending_badge = if view.pending_restart {
        html::badge("warn", "pending restart")
    } else {
        html::badge("ok", "in sync")
    };
    let desired_rows: String = view
        .installed
        .iter()
        .map(|m| {
            let actions = if can_manage {
                let mut controls = String::new();
                let (label, action, kind, enabled_target, class) = if m.enabled {
                    ("Disable", "disable", "mod_disable", false, "btn-secondary btn-sm")
                } else {
                    ("Enable", "enable", "mod_enable", true, "btn-primary btn-sm")
                };
                let _ = enabled_target;
                controls.push_str(&action_button(
                    label,
                    class,
                    "mods.panel",
                    action,
                    kind,
                    &server_id,
                    revision,
                    json!({"kind": kind, "server_id": server_id, "mod_id": m.mod_id}),
                    None,
                    "required",
                    None,
                    None,
                ));
                controls.push(' ');
                controls.push_str(&action_button(
                    "Remove",
                    "btn-danger btn-sm",
                    "mods.panel",
                    "remove",
                    "mod_remove",
                    &server_id,
                    revision,
                    json!({"kind": "mod_remove", "server_id": server_id, "mod_id": m.mod_id}),
                    None,
                    "required",
                    Some("Remove this mod from the server?"),
                    None,
                ));
                format!("<td><div class=\"action-toolbar\">{controls}</div></td>")
            } else {
                "<td class=\"muted\">read-only</td>".into()
            };
            let (badge_tone, badge_label) = crate::mods::install_badge(&m.native_artifact);
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td>{actions}</tr>",
                html::esc(&m.mod_id),
                html::clean(&m.version, 32),
                html::clean(&m.api, 16),
                html::clean(&m.side, 16),
                html::badge(badge_tone, badge_label),
                html::badge(
                    if m.provenance == crate::mods::ModProvenance::Catalog {
                        "ok"
                    } else {
                        "warn"
                    },
                    m.provenance.as_str()
                ),
                html::esc(&m.archive_sha256),
                if m.enabled { "enabled" } else { "disabled" }
            )
        })
        .collect();
    let desired_rows = if desired_rows.is_empty() {
        "<tr><td colspan=\"9\" class=\"muted\">No desired mods configured for this server.</td></tr>".to_string()
    } else {
        desired_rows
    };
    let applied_rows: String = view
        .applied
        .iter()
        .map(|m| {
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                html::esc(&m.mod_id),
                html::clean(&m.version, 32),
                html::esc(&m.archive_sha256),
                html::clean(m.provenance.as_str(), 16)
            )
        })
        .collect();
    let applied_rows = if applied_rows.is_empty() {
        "<tr><td colspan=\"4\" class=\"muted\">No applied mods reported yet.</td></tr>".to_string()
    } else {
        applied_rows
    };
    let snap_rows: String = view
        .snapshots
        .iter()
        .map(|s| {
            let actions = if can_manage {
                format!(
                    "<td>{}</td>",
                    action_button(
                        "Rollback",
                        "btn-secondary btn-sm",
                        "mods.panel",
                        "rollback",
                        "mod_rollback",
                        &server_id,
                        revision,
                        json!({"kind": "mod_rollback", "server_id": server_id, "snapshot_id": s.snapshot_id}),
                        None,
                        "required",
                        Some("Rollback mods to this snapshot?"),
                        None,
                    )
                )
            } else {
                "<td class=\"muted\">read-only</td>".into()
            };
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>{actions}</tr>",
                html::esc(&s.snapshot_id),
                html::fmt_ts(s.created_at_ms),
                html::clean(&s.reason, 120),
                s.mod_count,
                s.file_count
            )
        })
        .collect();
    let snap_rows = if snap_rows.is_empty() {
        "<tr><td colspan=\"6\" class=\"muted\">No pre-change mod snapshots yet.</td></tr>"
            .to_string()
    } else {
        snap_rows
    };
    let controls_html = if can_manage {
        let mut upload = action_form_open(
            "form-grid",
            "mods.panel",
            "upload",
            "mod_upload_install",
            &server_id,
            revision,
            None,
            None,
            "required",
            Some("Upload and install this mod package?"),
            None,
        );
        upload.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<div class=\"field\"><label>Filename (.smod) <input name=\"filename\" maxlength=\"255\" placeholder=\"example.smod\" required></label></div>\
<div class=\"field\"><label>Mod archive <input type=\"file\" name=\"content_b64\" data-b64-file accept=\".smod,.zip\" required></label></div>\
<button type=\"submit\" class=\"btn-primary\">Upload &amp; Install</button></form>",
            sid = html::esc(&server_id)
        ));
        let mut catalog = action_form_open(
            "form-grid",
            "mods.panel",
            "install",
            "mod_install_catalog",
            &server_id,
            revision,
            None,
            None,
            "required",
            Some("Install this mod from the pinned catalog?"),
            None,
        );
        catalog.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<div class=\"field\"><label>Mod ID <input name=\"mod_id\" maxlength=\"64\" required></label></div>\
<div class=\"field\"><label>SHA-256 <input name=\"sha256\" maxlength=\"64\" required></label></div>\
<div class=\"field\"><label>Optional catalog artifact base64 <textarea name=\"content_b64\" rows=\"2\"></textarea></label></div>\
<button type=\"submit\" class=\"btn-secondary\">Install from catalog</button></form>",
            sid = html::esc(&server_id)
        ));
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Upload &amp; install mod</h2></div>{upload}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Install pinned catalog mod</h2></div>{catalog}</section>"
        )
    } else {
        String::new()
    };
    let rollout_html = view
        .last_rollout
        .as_ref()
        .map(|r| {
            format!(
                "<p>{} · {} · targets {} · applied {} · rolled_back {}</p>",
                html::esc(&r.rollout_id),
                html::badge(
                    if r.status == "completed" {
                        "ok"
                    } else {
                        "warn"
                    },
                    &r.status
                ),
                html::clean(&r.targets.join(", "), 200),
                html::clean(&r.applied_targets.join(", "), 200),
                r.rolled_back
            )
        })
        .unwrap_or_else(|| "<p class=\"muted\">No fleet rollout recorded.</p>".into());
    let catalog_client = state.catalog.clone();
    let (catalog_snapshot, catalog_source) =
        match crate::blocking::run_blocking(crate::blocking::CATALOG_BLOCKING_TIMEOUT, move || {
            catalog_client.snapshot_with_source()
        })
        .await
        {
            Ok(v) => v,
            Err(_) => (
                catalog::OfficialCatalog::embedded(),
                CatalogSource::Embedded,
            ),
        };
    let catalog_html = catalog_browser_section(
        &catalog_snapshot,
        catalog_source,
        &server_id,
        revision,
        can_manage,
        &catalog_query,
    );
    let pinned_entries = state.catalog_entries();
    let installed_ids: Vec<String> = view.installed.iter().map(|m| m.mod_id.clone()).collect();
    let pinned_html = pinned_catalog_section(
        &pinned_entries,
        &server_id,
        revision,
        can_manage,
        &installed_ids,
        &catalog_query,
    );
    let content = format!(
        "<header class=\"page-head\"><h1>.smod Manager · {sid}</h1><p>{label} · desired vs applied {pending}</p></header>\
{controls_html}\
{pinned_html}\
{catalog_html}\
<section class=\"card\"><div class=\"card-head\"><h2>Desired mods</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Mod</th><th scope=\"col\">Version</th><th scope=\"col\">API</th><th scope=\"col\">Side</th><th scope=\"col\">Install</th><th scope=\"col\">Provenance</th><th scope=\"col\">SHA-256</th><th scope=\"col\">State</th><th scope=\"col\">Actions</th></tr></thead><tbody>{desired_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Applied runtime</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Mod</th><th scope=\"col\">Version</th><th scope=\"col\">SHA-256</th><th scope=\"col\">Provenance</th></tr></thead><tbody>{applied_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Fleet rollout</h2></div>{rollout_html}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Pre-change snapshots</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Snapshot</th><th scope=\"col\">Created</th><th scope=\"col\">Reason</th><th scope=\"col\">Mods</th><th scope=\"col\">Files</th><th scope=\"col\">Actions</th></tr></thead><tbody>{snap_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Actions API</h2></div><p class=\"muted\">Use typed actions <code>mod_install_catalog</code>, <code>mod_upload_install</code>, <code>mod_enable</code>, <code>mod_disable</code>, <code>mod_update</code>, <code>mod_remove</code>, <code>mod_rollback</code>, <code>mod_fleet_rollout</code> with exact <code>expected_revision</code>, step-up, reason and audit-before-apply. Custom uploads stay permanently tagged <code>untrusted</code>; native cdylib only, zero WASM.</p></section>",
        sid = html::esc(&server_id),
        label = html::clean(&server.label, 100),
        pending = pending_badge,
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!(".smod Manager · {server_id}"),
        "servers",
        &server_id,
        "mods",
        &content,
    )
    .into_response()
}

async fn api_mods_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelModsRead, &server_id)
    {
        return res;
    }
    let view = state.mods_view(&server_id);
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "mods": view })),
    )
        .into_response()
}

#[derive(Debug, Clone, Default, Deserialize)]
struct CatalogQuery {
    q: Option<String>,
    category: Option<String>,
    kind: Option<String>,
    build: Option<String>,
}

fn catalog_query_string(query: &CatalogQuery) -> String {
    let q = query.q.as_deref().unwrap_or("").trim();
    let category = query.category.as_deref().unwrap_or("").trim();
    let kind = query.kind.as_deref().unwrap_or("").trim();
    format!(
        "q={q}&category={category}&kind={kind}&build={}",
        query.build.as_deref().unwrap_or("")
    )
}

fn pinned_catalog_section(
    entries: &[crate::mods::CatalogEntryView],
    server_id: &str,
    revision: u64,
    can_manage: bool,
    installed_ids: &[String],
    query: &CatalogQuery,
) -> String {
    let needle = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);
    let selected_cat = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("");
    let mut category_options = String::from("<option value=\"\">All categories</option>");
    let mut all_categories: Vec<String> = entries
        .iter()
        .flat_map(|e| e.categories.iter().cloned())
        .collect();
    all_categories.sort();
    all_categories.dedup();
    for category in &all_categories {
        let selected = if category == selected_cat {
            " selected"
        } else {
            ""
        };
        category_options.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            html::esc(category),
            selected,
            html::esc(category)
        ));
    }
    let mut rows = String::new();
    let mut shown = 0usize;
    for entry in entries {
        if !selected_cat.is_empty()
            && !entry.categories.iter().any(|c| c == selected_cat)
            && entry.category != selected_cat
        {
            continue;
        }
        if let Some(q) = &needle {
            let haystack = format!(
                "{} {} {} {} {}",
                entry.id,
                entry.name,
                entry.description,
                entry.category,
                entry.categories.join(" ")
            )
            .to_ascii_lowercase();
            if !haystack.contains(q) {
                continue;
            }
        }
        shown += 1;
        let installed =
            installed_ids.contains(&entry.canonical_id) || installed_ids.contains(&entry.id);
        let action = if can_manage {
            if installed {
                action_button(
                    "Update",
                    "btn-secondary btn-sm",
                    "mods.panel",
                    "update",
                    "mod_update",
                    server_id,
                    revision,
                    json!({
                        "kind": "mod_update",
                        "server_id": server_id,
                        "mod_id": entry.id,
                        "sha256": entry.sha256,
                    }),
                    None,
                    "required",
                    Some("Update this installed mod from the pinned catalog?"),
                    None,
                )
            } else {
                action_button(
                    "Install",
                    "btn-primary btn-sm",
                    "mods.panel",
                    "install-pinned",
                    "mod_install_catalog",
                    server_id,
                    revision,
                    json!({
                        "kind": "mod_install_catalog",
                        "server_id": server_id,
                        "mod_id": entry.id,
                        "sha256": entry.sha256,
                    }),
                    None,
                    "required",
                    Some("Install this mod from the pinned catalog.json?"),
                    None,
                )
            }
        } else {
            "<span class=\"muted\">read-only</span>".to_string()
        };
        let categories = if entry.categories.is_empty() {
            html::clean(&entry.category, 32)
        } else {
            entry
                .categories
                .iter()
                .map(|c| html::badge("unknown", c))
                .collect::<Vec<_>>()
                .join(" ")
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}<br><span class=\"muted\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html::esc(&entry.id),
            html::clean(&entry.name, 80),
            html::clean(&entry.description, 180),
            categories,
            html::clean(&entry.version, 32),
            html::badge(if entry.panel_snapshot { "ok" } else { "unknown" }, if entry.panel_snapshot { "panel snapshot" } else { "no snapshot" }),
            html::badge(if installed { "ok" } else { "unknown" }, if installed { "installed" } else { "available" }),
            html::esc(&entry.sha256),
            action
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"8\" class=\"muted\">No pinned catalog plugins match these filters.</td></tr>",
        );
    }
    format!(
        "<section class=\"card\"><div class=\"card-head\"><h2>Pinned catalog.json · 1-click installer</h2><span class=\"muted\">{} plugin(s) matching · {} pinned by SHA-256</span></div>\
<form class=\"catalog-filter\" method=\"get\" action=\"/servers/{}/mods\">\
<input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search pinned plugins\" aria-label=\"Search pinned plugins\">\
<select name=\"category\" aria-label=\"Filter pinned plugins by category\">{}</select>\
<button type=\"submit\" class=\"btn-secondary\">Filter</button></form>\
<p class=\"muted\">Source: local catalog.json (or builtin 43-plugin fallback). Every install/update verifies the exact pinned SHA-256, confines extraction to the server mods directory and refuses path traversal or symlinks.</p>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Plugin ID</th><th scope=\"col\">Name / description</th><th scope=\"col\">Categories</th><th scope=\"col\">Version</th><th scope=\"col\">Panel</th><th scope=\"col\">Status</th><th scope=\"col\">SHA-256</th><th scope=\"col\">Action</th></tr></thead><tbody>{}</tbody></table></div></section>",
        shown,
        entries.len(),
        html::esc(server_id),
        html::esc(query.q.as_deref().unwrap_or("")),
        category_options,
        rows
    )
}

fn catalog_browser_section(
    catalog: &catalog::OfficialCatalog,
    source: CatalogSource,
    server_id: &str,
    revision: u64,
    can_manage: bool,
    query: &CatalogQuery,
) -> String {
    let projects = catalog.filter_projects(
        query.q.as_deref(),
        query.category.as_deref(),
        query.kind.as_deref(),
        query.build.as_deref(),
    );
    let source_label = match source {
        CatalogSource::Live => "live index",
        CatalogSource::Embedded => "embedded 43-plugin fallback",
    };
    let mut category_options = String::from("<option value=\"\">All categories</option>");
    let selected_cat = query.category.as_deref().unwrap_or("");
    for category in &catalog.categories {
        let selected = if category.id == selected_cat {
            " selected"
        } else {
            ""
        };
        category_options.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            html::esc(&category.id),
            selected,
            html::esc(&category.id)
        ));
    }
    let selected_kind = query.kind.as_deref().unwrap_or("");
    let mut kind_options = String::from("<option value=\"\">All kinds</option>");
    for kind in ["native-mod", "mod"] {
        let selected = if kind == selected_kind {
            " selected"
        } else {
            ""
        };
        kind_options.push_str(&format!(
            "<option value=\"{kind}\"{selected}>{kind}</option>"
        ));
    }
    let mut rows = String::new();
    for project in &projects {
        let Some(release) = project.latest_release() else {
            continue;
        };
        let icon_html = if !project.icon.is_empty()
            && catalog::validate_icon_rel_path(&project.icon).is_ok()
            && catalog::validate_project_id(&project.id).is_ok()
        {
            format!(
                "<img class=\"mod-icon\" src=\"/api/v1/catalog/icon/{}\" alt=\"\" width=\"32\" height=\"32\" loading=\"lazy\">",
                html::esc(&project.id)
            )
        } else {
            "<span class=\"mod-icon mod-icon-fallback\" aria-hidden=\"true\">☀</span>".to_string()
        };
        let categories = if project.categories.is_empty() {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            project
                .categories
                .iter()
                .map(|c| html::badge("unknown", c))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let fits = if release.fits.is_empty() {
            "<span class=\"muted\">no compatible build listed</span>".to_string()
        } else {
            html::clean(&release.fits.join(", "), 160)
        };
        let action = if can_manage {
            if release.sha256.len() == 64 && release.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                action_button(
                    "Install",
                    "btn-primary btn-sm",
                    "mods.panel",
                    "install",
                    "mod_install_catalog",
                    server_id,
                    revision,
                    json!({
                        "kind": "mod_install_catalog",
                        "server_id": server_id,
                        "mod_id": project.mod_id,
                        "sha256": release.sha256,
                    }),
                    None,
                    "required",
                    Some("Install this mod from the Official Sunrise Mods Catalog?"),
                    None,
                )
            } else {
                "<span class=\"muted\">unavailable</span>".to_string()
            }
        } else {
            "<span class=\"muted\">read-only</span>".to_string()
        };
        let (badge_tone, badge_label) = crate::mods::catalog_badge(&project.kind);
        rows.push_str(&format!(
            "<tr><td><div class=\"mod-cell\">{icon_html}<span class=\"mod-meta\"><strong>{}</strong><br><code>{}</code> <span class=\"muted\">{}</span></span></div></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}<br><span class=\"muted\">{} downloads · {}</span></td><td>{}</td><td>{}</td></tr>",
            html::clean(&project.name, 80),
            html::esc(&project.mod_id),
            html::clean(&project.id, 24),
            html::clean(&project.summary, 240),
            categories,
            html::clean(&release.version, 40),
            html::badge(badge_tone, badge_label),
            html::esc(&html::bytes_human(release.size)),
            project.downloads,
            html::esc(&project.kind),
            fits,
            action
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"8\" class=\"muted\">No official catalog mods match these filters.</td></tr>",
        );
    }
    format!(
        "<section class=\"card\"><div class=\"card-head\"><h2>Official Sunrise Mods Catalog</h2><span class=\"muted\">{} · {}</span></div>\
<form class=\"catalog-filter\" method=\"get\" action=\"/servers/{}/mods\">\
<input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search official mods\" aria-label=\"Search official mods\">\
<select name=\"category\" aria-label=\"Filter by category\">{}</select>\
<select name=\"kind\" aria-label=\"Filter by kind\">{}</select>\
<button type=\"submit\" class=\"btn-secondary\">Filter</button></form>\
<p class=\"muted\">Live catalog from playsunrise.net/mods · {} matching mod(s) · icons are proxied locally, no third-party browser requests.</p>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Mod</th><th scope=\"col\">Summary</th><th scope=\"col\">Categories</th><th scope=\"col\">Latest</th><th scope=\"col\">Install</th><th scope=\"col\">Size / downloads</th><th scope=\"col\">Compatibility</th><th scope=\"col\">Action</th></tr></thead><tbody>{}</tbody></table></div></section>",
        source_label,
        html::esc(&catalog.generated),
        html::esc(server_id),
        html::esc(query.q.as_deref().unwrap_or("")),
        category_options,
        kind_options,
        projects.len(),
        rows
    )
}

async fn api_catalog_mods(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<CatalogQuery>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelModsRead) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.mods.read is required",
        );
    }
    let catalog_client = state.catalog.clone();
    let (catalog, source) =
        match crate::blocking::run_blocking(crate::blocking::CATALOG_BLOCKING_TIMEOUT, move || {
            catalog_client.snapshot_with_source()
        })
        .await
        {
            Ok(v) => v,
            Err(msg) => {
                return api_error(StatusCode::GATEWAY_TIMEOUT, "catalog_timeout", &msg);
            }
        };
    let projects = catalog.filter_projects(
        query.q.as_deref(),
        query.category.as_deref(),
        query.kind.as_deref(),
        query.build.as_deref(),
    );
    let mods: Vec<catalog::CatalogModView> = projects
        .iter()
        .filter_map(|p| catalog::CatalogModView::from_project(p))
        .collect();
    let categories: Vec<Value> = catalog
        .categories
        .iter()
        .map(|c| json!({"id": c.id, "icon": c.icon, "kinds": c.kinds}))
        .collect();
    let builds: Vec<Value> = catalog
        .builds
        .iter()
        .map(|b| json!({"id": b.id, "commit": b.commit}))
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "source": source,
            "generated": catalog.generated,
            "serial": catalog.serial,
            "query": catalog_query_string(&query),
            "count": mods.len(),
            "categories": categories,
            "builds": builds,
            "mods": mods,
        })),
    )
        .into_response()
}

async fn catalog_icon_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(project_id): Path<String>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelModsRead) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.mods.read is required",
        );
    }
    let client = state.catalog.clone();
    let project = project_id.clone();
    let resolved =
        crate::blocking::run_blocking(crate::blocking::CATALOG_BLOCKING_TIMEOUT, move || {
            client.resolve_icon(&project)
        })
        .await;
    let resolved = match resolved {
        Ok(v) => v,
        Err(msg) => {
            return api_error(StatusCode::GATEWAY_TIMEOUT, "catalog_timeout", &msg);
        }
    };
    match resolved {
        Ok(icon) => {
            let mut res = Response::new(Body::from(icon.bytes));
            *res.status_mut() = StatusCode::OK;
            let h = res.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(icon.content_type));
            h.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
            res
        }
        Err(e) => {
            let code = match e.status {
                404 => "not_found",
                413 => "payload_too_large",
                502 | 503 => "upstream_error",
                _ => "invalid_input",
            };
            api_error(
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
                code,
                &e.message,
            )
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModsUploadBody {
    filename: String,
    content_b64: String,
    #[serde(default)]
    sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn mods_upload_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ModsUploadBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed mod upload request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "mods.panel".into(),
        action_id: "upload".into(),
        kind: wire::ActionKind::ModUploadInstall,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ModUploadInstall {
            server_id,
            filename: body.filename,
            content_b64: body.content_b64,
            sha256: body.sha256,
        },
    };
    let outcome = state
        .execute_mutation_async(principal.clone(), request.clone(), None)
        .await;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(outcome.body)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModsReportAppliedBody {
    applied: Vec<String>,
}

async fn mods_report_applied(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ModsReportAppliedBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelModsManage, &server_id)
    {
        return res;
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed applied report body",
        );
    };
    let matched = state.report_applied_mods(&server_id, &body.applied);
    let view = state.mods_view(&server_id);
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "matched": matched,
            "pending_restart": view.pending_restart,
            "mods": view,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct DatapacksQuery {
    world: Option<String>,
}

fn datapacks_default_world(state: &AppState, server_id: &str) -> (Vec<String>, String) {
    let mut worlds = state.datapack_worlds(server_id);
    if worlds.is_empty() {
        worlds.push("world".into());
    }
    let default = worlds[0].clone();
    (worlds, default)
}

async fn datapacks_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(query): Query<DatapacksQuery>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    if !can_at_server(
        &state,
        &principal,
        Permission::PanelDatapacksRead,
        &server_id,
    ) {
        return forbidden_page(&state, &identity, "panel.datapacks.read is required");
    }
    let (mut worlds, default_world) = datapacks_default_world(&state, &server_id);
    let world = match query.world.as_deref() {
        Some(raw) => match crate::datapacks::canonical_world_id(raw) {
            Ok(w) => w,
            Err(e) => {
                return not_found_page(&state, &identity, &format!("invalid world: {}", e.message));
            }
        },
        None => default_world,
    };
    if !worlds.contains(&world) {
        worlds.push(world.clone());
    }
    let view = match state.datapacks_view(&server_id, &world) {
        Ok(v) => v,
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let content = format!(
                "<header class=\"page-head\"><h1>Datapacks Manager · {sid}</h1></header>\
<section class=\"card\"><h1>Datapacks error</h1><p>{msg}</p></section>",
                sid = html::esc(&server_id),
                msg = html::clean(&e.message, 300),
            );
            return (
                status,
                render_server(
                    &state,
                    &identity,
                    &principal,
                    "Datapacks Manager",
                    "servers",
                    &server_id,
                    "datapacks",
                    &content,
                ),
            )
                .into_response();
        }
    };
    let selector: String = worlds
        .iter()
        .map(|w| {
            let active = if w == &world {
                " aria-current=\"page\""
            } else {
                ""
            };
            format!(
                "<a href=\"/servers/{sid}/datapacks?world={w}\"{active}>{w}</a>",
                sid = html::esc(&server_id),
                w = html::esc(w),
            )
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let can_manage = can_at_server(
        &state,
        &principal,
        Permission::PanelDatapacksManage,
        &server_id,
    );
    let revision = view.revision;
    let mode_badge = if view.pending_restart {
        html::badge("warn", "pending restart")
    } else if view.hot_reload_supported {
        html::badge("ok", "reload supported (/reload)")
    } else {
        html::badge("warn", "restart required (hot reload unsupported)")
    };
    let pack_rows: String = view
        .packs
        .iter()
        .map(|p| {
            let actions = if can_manage {
                let mut controls = String::new();
                let (label, action, kind, class) = if p.enabled {
                    (
                        "Disable",
                        "disable",
                        "datapack_disable",
                        "btn-secondary btn-sm",
                    )
                } else {
                    ("Enable", "enable", "datapack_enable", "btn-primary btn-sm")
                };
                controls.push_str(&action_button(
                    label,
                    class,
                    "datapacks.panel",
                    action,
                    kind,
                    &server_id,
                    revision,
                    json!({"kind": kind, "server_id": server_id, "world_id": world, "pack_id": p.pack_id}),
                    None,
                    "required",
                    None,
                    None,
                ));
                controls.push(' ');
                controls.push_str(&action_button(
                    "Remove",
                    "btn-danger btn-sm",
                    "datapacks.panel",
                    "remove",
                    "datapack_remove",
                    &server_id,
                    revision,
                    json!({"kind": "datapack_remove", "server_id": server_id, "world_id": world, "pack_id": p.pack_id}),
                    None,
                    "required",
                    Some("Remove this datapack from the world?"),
                    None,
                ));
                format!("<td><div class=\"action-toolbar\">{controls}</div></td>")
            } else {
                "<td class=\"muted\">read-only</td>".into()
            };
            format!(
                "<tr><td>{order}</td><td><code>{pack}</code></td><td>{file}</td><td>{state_badge}</td><td>{fmt}</td><td>{desc}</td><td><code>{sha}</code></td><td>{size}</td><td>{entries}</td>{actions}</tr>",
                order = p
                    .order_index
                    .map(|i| (i + 1).to_string())
                    .unwrap_or_else(|| "—".into()),
                pack = html::esc(&p.pack_id),
                file = html::esc(&p.filename),
                state_badge = html::badge(if p.enabled { "ok" } else { "unknown" }, if p.enabled { "enabled" } else { "disabled" }),
                fmt = p.pack_format,
                desc = html::esc(&p.description),
                sha = html::esc(&p.sha256),
                size = p.size_bytes,
                entries = p.entry_count,
            )
        })
        .collect();
    let pack_rows = if pack_rows.is_empty() {
        "<tr><td colspan=\"10\" class=\"muted\">No datapacks found in this world.</td></tr>"
            .to_string()
    } else {
        pack_rows
    };
    let warning_rows: String = if view.warnings.is_empty() {
        "<tr><td colspan=\"4\" class=\"muted\">No conflicts or worldgen warnings.</td></tr>".into()
    } else {
        view.warnings
            .iter()
            .map(|w| {
                format!(
                    "<tr><td>{kind}</td><td>{packs}</td><td>{paths}</td><td>{msg}</td></tr>",
                    kind = html::badge(
                        if w.kind == "conflict" {
                            "warn"
                        } else {
                            "unknown"
                        },
                        &w.kind
                    ),
                    packs = html::esc(&w.pack_ids.join(", ")),
                    paths = html::esc(&w.paths.join(", ")),
                    msg = html::clean(&w.message, 300),
                )
            })
            .collect()
    };
    let snapshot_rows: String = view
        .snapshots
        .iter()
        .map(|s| {
            let actions = if can_manage {
                format!(
                    "<td>{}</td>",
                    action_button(
                        "Rollback",
                        "btn-secondary btn-sm",
                        "datapacks.panel",
                        "rollback",
                        "datapack_rollback",
                        &server_id,
                        revision,
                        json!({"kind": "datapack_rollback", "server_id": server_id, "world_id": world, "snapshot_id": s.snapshot_id}),
                        None,
                        "required",
                        Some("Rollback datapacks to this snapshot?"),
                        None,
                    )
                )
            } else {
                "<td class=\"muted\">read-only</td>".into()
            };
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>{actions}</tr>",
                html::esc(&s.snapshot_id),
                html::fmt_ts(s.created_at_ms),
                html::clean(&s.reason, 120),
                s.pack_count,
                s.file_count,
            )
        })
        .collect();
    let snapshot_rows = if snapshot_rows.is_empty() {
        "<tr><td colspan=\"6\" class=\"muted\">No pre-change datapack snapshots yet.</td></tr>"
            .to_string()
    } else {
        snapshot_rows
    };
    let controls_html = if can_manage {
        let mut upload = action_form_open(
            "form-grid",
            "datapacks.panel",
            "upload",
            "datapack_install",
            &server_id,
            revision,
            None,
            None,
            "required",
            Some("Upload and install this datapack?"),
            None,
        );
        upload.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<input type=\"hidden\" name=\"world_id\" value=\"{world}\">\
<div class=\"field\"><label>Filename (.zip) <input name=\"filename\" maxlength=\"128\" placeholder=\"my-pack.zip\" required></label></div>\
<div class=\"field\"><label>Datapack archive <input type=\"file\" name=\"content_b64\" data-b64-file accept=\".zip\" required></label></div>\
<button type=\"submit\" class=\"btn-primary\">Upload &amp; Install</button></form>",
            sid = html::esc(&server_id),
            world = html::esc(&world)
        ));
        let reload = action_button(
            "Reload Datapacks",
            "btn-secondary btn-sm",
            "datapacks.panel",
            "reload",
            "datapack_reload",
            &server_id,
            revision,
            json!({"kind": "datapack_reload", "server_id": server_id, "world_id": world}),
            None,
            "required",
            Some("Reload datapacks for this world?"),
            None,
        );
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Upload &amp; install datapack</h2></div>{upload}</section>\
<section class=\"card\"><div class=\"card-head\"><h2>Reload</h2></div><div class=\"action-toolbar\">{reload}</div></section>"
        )
    } else {
        String::new()
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Datapacks Manager · {sid}</h1><p>{label} · world <code>{world}</code> · revision {rev} · apply mode <strong>{mode}</strong> {badge}</p></header>\
{controls_html}\
<section class=\"card\"><div class=\"card-head\"><h2>World selector</h2></div><p>{selector}</p><p class=\"muted\">Per-world staged semantics under <code>&lt;world&gt;/datapacks/</code> with <code>.zip</code>/<code>.zip.disabled</code> and atomic <code>datapack_order.json</code>. Live <code>level.dat</code> is never written.</p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Load order &amp; packs</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Order</th><th scope=\"col\">Pack</th><th scope=\"col\">File</th><th scope=\"col\">State</th><th scope=\"col\">Format</th><th scope=\"col\">Description</th><th scope=\"col\">SHA-256</th><th scope=\"col\">Bytes</th><th scope=\"col\">Entries</th><th scope=\"col\">Actions</th></tr></thead><tbody>{pack_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Conflicts &amp; worldgen warnings</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Kind</th><th scope=\"col\">Packs</th><th scope=\"col\">Paths</th><th scope=\"col\">Detail</th></tr></thead><tbody>{warning_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Pre-change snapshots</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Snapshot</th><th scope=\"col\">Created</th><th scope=\"col\">Reason</th><th scope=\"col\">Packs</th><th scope=\"col\">Files</th><th scope=\"col\">Actions</th></tr></thead><tbody>{snapshot_rows}</tbody></table></div></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Actions API</h2></div><p class=\"muted\">Use typed actions <code>datapack_install</code>, <code>datapack_enable</code>, <code>datapack_disable</code>, <code>datapack_reorder</code>, <code>datapack_remove</code>, <code>datapack_rollback</code> and <code>datapack_reload</code> with exact <code>expected_revision</code>, step-up, reason and audit-before-apply. <code>/reload</code> requires runtime-confirmed hot-reload support; otherwise the action is rejected with <code>requires_restart</code>.</p></section>",
        sid = html::esc(&server_id),
        label = html::clean(&server.label, 100),
        world = html::esc(&world),
        rev = view.revision,
        mode = view.apply_mode,
        badge = mode_badge,
        selector = selector,
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Datapacks Manager · {server_id}"),
        "servers",
        &server_id,
        "datapacks",
        &content,
    )
    .into_response()
}

async fn api_datapacks_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(query): Query<DatapacksQuery>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) = require_server_permission(
        &state,
        &principal,
        Permission::PanelDatapacksRead,
        &server_id,
    ) {
        return res;
    }
    let (worlds, default_world) = datapacks_default_world(&state, &server_id);
    let world = match query.world.as_deref() {
        Some(raw) => match crate::datapacks::canonical_world_id(raw) {
            Ok(w) => w,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, "invalid_input", &e.message),
        },
        None => default_world,
    };
    match state.datapacks_view(&server_id, &world) {
        Ok(view) => (
            StatusCode::OK,
            Json(json!({
                "schema_version": 1,
                "worlds": worlds,
                "datapacks": view,
            })),
        )
            .into_response(),
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            api_error(status, e.code.as_str(), &e.message)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatapacksUploadBody {
    world_id: String,
    filename: String,
    content_b64: String,
    #[serde(default)]
    sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn datapacks_upload_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<DatapacksUploadBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed datapack upload request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "datapacks.panel".into(),
        action_id: "upload".into(),
        kind: wire::ActionKind::DatapackInstall,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::DatapackInstall {
            server_id,
            world_id: body.world_id,
            filename: body.filename,
            content_b64: body.content_b64,
            sha256: body.sha256,
        },
    };
    let outcome = state
        .execute_mutation_async(principal.clone(), request.clone(), None)
        .await;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(outcome.body)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatapacksReloadBody {
    world_id: String,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn datapacks_reload_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<DatapacksReloadBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed datapack reload request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "datapacks.panel".into(),
        action_id: "reload".into(),
        kind: wire::ActionKind::DatapackReload,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::DatapackReload {
            server_id,
            world_id: body.world_id,
        },
    };
    let outcome = state
        .execute_mutation_async(principal.clone(), request.clone(), None)
        .await;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(outcome.body)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatapacksRuntimeBody {
    running: bool,
    hot_reload_supported: bool,
}

async fn datapacks_runtime_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<DatapacksRuntimeBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) = require_server_permission(
        &state,
        &principal,
        Permission::PanelDatapacksManage,
        &server_id,
    ) {
        return res;
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed datapack runtime probe body",
        );
    };
    state.set_datapack_runtime(&server_id, body.running, body.hot_reload_supported);
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "server_id": server_id,
            "running": body.running,
            "hot_reload_supported": body.hot_reload_supported,
        })),
    )
        .into_response()
}

async fn resourcepacks_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    let Some(server) = state.server(&server_id) else {
        return not_found_page(&state, &identity, &format!("unknown server {server_id}"));
    };
    if !can_at_server(
        &state,
        &principal,
        Permission::PanelResourcepacksRead,
        &server_id,
    ) {
        return forbidden_page(&state, &identity, "panel.resourcepacks.read is required");
    }
    let view = match state.resourcepacks_view(&server_id) {
        Ok(v) => v,
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let content = format!(
                "<header class=\"page-head\"><h1>Resource Packs Manager · {sid}</h1></header>\
<section class=\"card\"><h1>Resource packs error</h1><p>{msg}</p></section>",
                sid = html::esc(&server_id),
                msg = html::clean(&e.message, 300),
            );
            return (
                status,
                render_server(
                    &state,
                    &identity,
                    &principal,
                    "Resource Packs Manager",
                    "servers",
                    &server_id,
                    "resource-packs",
                    &content,
                ),
            )
                .into_response();
        }
    };
    let can_manage = can_at_server(
        &state,
        &principal,
        Permission::PanelResourcepacksManage,
        &server_id,
    );
    let revision = view.revision;
    let version_rows: String = if view.versions.is_empty() {
        "<tr><td colspan=\"9\" class=\"muted\">No hosted resource pack versions yet.</td></tr>"
            .into()
    } else {
        view.versions
            .iter()
            .map(|v| {
                let active = if v.active {
                    html::badge("ok", "active")
                } else {
                    html::badge("unknown", "inactive")
                };
                let actions = if can_manage {
                    let mut controls = String::new();
                    if !v.active {
                        controls.push_str(&action_button(
                            "Activate",
                            "btn-primary btn-sm",
                            "resourcepacks.panel",
                            "activate",
                            "resource_pack_activate",
                            &server_id,
                            revision,
                            json!({"kind": "resource_pack_activate", "server_id": server_id, "version_id": v.version_id, "base_sha256": view.properties_sha256}),
                            None,
                            "required",
                            Some("Activate this resource pack on the server?"),
                            None,
                        ));
                        controls.push(' ');
                    }
                    controls.push_str(&action_button(
                        "Remove",
                        "btn-danger btn-sm",
                        "resourcepacks.panel",
                        "remove",
                        "resource_pack_remove",
                        &server_id,
                        revision,
                        json!({"kind": "resource_pack_remove", "server_id": server_id, "version_id": v.version_id, "base_sha256": view.state_sha256}),
                        None,
                        "required",
                        Some("Remove this hosted resource pack version?"),
                        None,
                    ));
                    format!("<td><div class=\"action-toolbar\">{controls}</div></td>")
                } else {
                    "<td class=\"muted\">read-only</td>".into()
                };
                format!(
                    "<tr><td><code>{id}</code></td><td>{file}</td><td>{active}</td><td><a href=\"{dl}\">download</a></td><td><code>{sha1}</code></td><td><code>{sha256}</code></td><td>{fmt}</td><td>{size} · {desc}</td>{actions}</tr>",
                    id = html::esc(&v.version_id),
                    file = html::clean(&v.filename, 160),
                    active = active,
                    dl = html::esc(&v.download_path),
                    sha1 = html::esc(&v.sha1),
                    sha256 = html::esc(&v.sha256),
                    fmt = v.pack_format,
                    size = html::bytes_human(v.size_bytes),
                    desc = html::clean(&v.description, 200),
                )
            })
            .collect()
    };
    let snapshot_rows: String = if view.snapshots.is_empty() {
        "<tr><td colspan=\"6\" class=\"muted\">No pre-change snapshots yet.</td></tr>".into()
    } else {
        view.snapshots
            .iter()
            .map(|s| {
                let actions = if can_manage {
                    format!(
                        "<td>{}</td>",
                        action_button(
                            "Rollback",
                            "btn-secondary btn-sm",
                            "resourcepacks.panel",
                            "rollback",
                            "resource_pack_rollback",
                            &server_id,
                            revision,
                            json!({"kind": "resource_pack_rollback", "server_id": server_id, "snapshot_id": s.snapshot_id, "base_sha256": view.properties_sha256}),
                            None,
                            "required",
                            Some("Rollback server.properties to this snapshot?"),
                            None,
                        )
                    )
                } else {
                    "<td class=\"muted\">read-only</td>".into()
                };
                format!(
                    "<tr><td><code>{id}</code></td><td>{ts}</td><td>{reason}</td><td><code>{sha}</code></td><td>{size}</td>{actions}</tr>",
                    id = html::esc(&s.snapshot_id),
                    ts = html::fmt_ts(s.created_at_ms),
                    reason = html::clean(&s.reason, 120),
                    sha = html::esc(&s.properties_sha256),
                    size = html::bytes_human(s.size_bytes),
                )
            })
            .collect()
    };
    let active_url = view
        .resource_pack
        .as_deref()
        .map(|u| format!("<code>{}</code>", html::esc(u)))
        .unwrap_or_else(|| "<span class=\"muted\">unset</span>".into());
    let active_sha1 = view
        .resource_pack_sha1
        .as_deref()
        .map(|u| format!("<code>{}</code>", html::esc(u)))
        .unwrap_or_else(|| "<span class=\"muted\">unset</span>".into());
    let external_badge = if view.external_fetch_enabled {
        html::badge("warn", "external fetch enabled")
    } else {
        html::badge("ok", "external fetch disabled")
    };
    let upload_html = if can_manage {
        let mut upload = action_form_open(
            "form-grid",
            "resourcepacks.panel",
            "upload",
            "resource_pack_upload",
            &server_id,
            revision,
            None,
            None,
            "required",
            Some("Upload this resource pack archive?"),
            None,
        );
        upload.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<input type=\"hidden\" name=\"base_sha256\" value=\"{state_sha}\">\
<div class=\"field\"><label>Filename (.zip) <input name=\"filename\" maxlength=\"255\" placeholder=\"pack.zip\" required></label></div>\
<div class=\"field\"><label>Resource pack archive <input type=\"file\" name=\"content_b64\" data-b64-file accept=\".zip\" required></label></div>\
<button type=\"submit\" class=\"btn-primary\">Upload resource pack</button></form>",
            sid = html::esc(&server_id),
            state_sha = html::esc(&view.state_sha256)
        ));
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Upload resource pack</h2></div>{upload}</section>"
        )
    } else {
        String::new()
    };
    let external_form = if can_manage {
        let mut open = action_form_open(
            "resource-pack-form",
            "resourcepacks.panel",
            "external-url",
            "resource_pack_external_url_set",
            &server_id,
            revision,
            None,
            None,
            "required",
            Some("Set external resource pack URL?"),
            None,
        );
        open.push_str(&format!(
            "<input type=\"hidden\" name=\"server_id\" value=\"{sid}\">\
<input type=\"hidden\" name=\"base_sha256\" value=\"{prop_sha}\">\
<p><label>External HTTPS URL <input type=\"url\" name=\"url\" maxlength=\"2048\" required value=\"{url_value}\"></label></p>\
<p><label>SHA-1 (40 hex) <input type=\"text\" name=\"sha1\" maxlength=\"40\" value=\"{sha1_value}\"></label></p>\
<p><label>Prompt <input type=\"text\" name=\"prompt\" maxlength=\"512\"></label></p>\
<p><label><input type=\"checkbox\" name=\"require_resource_pack\" value=\"true\"{checked}> Require resource pack</label></p>\
<p class=\"muted\">Strict HTTPS-only, allowlisted hosts ({hosts}). External fetching is {fetch_state}; lockout guard requires a verified archive and matching SHA-1 whenever require-resource-pack=true. Submitted as JSON via sunriseAction.</p>\
<button type=\"submit\" class=\"btn-primary\">Set external URL</button></form>",
            sid = html::esc(&server_id),
            prop_sha = html::esc(&view.properties_sha256),
            url_value = html::esc(view.resource_pack.as_deref().unwrap_or("")),
            sha1_value = html::esc(view.resource_pack_sha1.as_deref().unwrap_or("")),
            checked = if view.require_resource_pack { " checked" } else { "" },
            hosts = html::clean(&view.external_host_allowlist.join(", "), 200),
            fetch_state = if view.external_fetch_enabled {
                "enabled by explicit privileged config"
            } else {
                "disabled by default"
            },
        ));
        open
    } else {
        "<p class=\"muted\">Your role can view resource pack settings but not modify them (panel.resourcepacks.manage required).</p>".into()
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Resource Packs Manager · {sid}</h1><p>{label} · revision {rev} · {external_badge}</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Active resource pack</h2></div><dl class=\"kv\"><dt>resource-pack</dt><dd>{url}</dd><dt>resource-pack-sha1</dt><dd>{sha1}</dd><dt>require-resource-pack</dt><dd>{require}</dd></dl><p class=\"muted\">Changing the resource pack requires players to reconnect (or restart their client) before the new pack is downloaded. With <code>require-resource-pack=true</code>, players who decline or fail the download are disconnected until they accept the pack.</p></section>\
{upload_html}\
<section class=\"card\"><div class=\"card-head\"><h2>Hosted versions</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Version</th><th scope=\"col\">Filename</th><th scope=\"col\">State</th><th scope=\"col\">Download</th><th scope=\"col\">SHA-1</th><th scope=\"col\">SHA-256</th><th scope=\"col\">Format</th><th scope=\"col\">Size / description</th><th scope=\"col\">Actions</th></tr></thead><tbody>{version_rows}</tbody></table></div><p class=\"muted\">Hosted archives are immutable, content-versioned and stored under an opaque ID. The currently active version cannot be deleted until <code>server.properties</code> points elsewhere.</p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>External URL form</h2></div>{external_form}<p class=\"muted\">Strict HTTPS-only, allowlisted hosts ({hosts}). External fetching is {fetch_state}; lockout guard requires a verified archive and matching SHA-1 whenever require-resource-pack=true.</p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Preview diff</h2></div><p class=\"muted\">POST <code>/api/v1/servers/{sid}/resource-packs/properties/preview</code> with <code>base_sha256</code> to preview the lossless diff before applying. Secrets such as <code>rcon.password</code> are always redacted in previews and audit; CR/LF/NUL injection is rejected.</p><pre class=\"evidence-body\">{redacted}</pre><p><a href=\"/api/v1/servers/{sid}/resource-packs\">JSON view</a></p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Rollback</h2></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Snapshot</th><th scope=\"col\">Created</th><th scope=\"col\">Reason</th><th scope=\"col\">Properties SHA-256</th><th scope=\"col\">Size</th><th scope=\"col\">Actions</th></tr></thead><tbody>{snapshot_rows}</tbody></table></div><p class=\"muted\">Use <code>resource_pack_rollback</code> with <code>snapshot_id</code>, <code>base_sha256</code>, <code>expected_revision</code>, step-up and reason. Rollback verifies the snapshot SHA-256, preserves mode/permissions and fsyncs the parent directory.</p></section>\
<section class=\"card\"><div class=\"card-head\"><h2>Actions API</h2></div><p class=\"muted\">Typed actions <code>resource_pack_upload</code>, <code>resource_pack_activate</code>, <code>resource_pack_external_url_set</code>, <code>resource_pack_remove</code> and <code>resource_pack_rollback</code> are closed, destructive, require a reason, bounded step-up, <code>expected_revision</code>, <code>base_sha256</code> CAS and audit-before-apply.</p></section>",
        sid = html::esc(&server_id),
        label = html::clean(&server.label, 100),
        rev = view.revision,
        external_badge = external_badge,
        url = active_url,
        sha1 = active_sha1,
        require = if view.require_resource_pack {
            "true"
        } else {
            "false"
        },
        hosts = html::clean(&view.external_host_allowlist.join(", "), 200),
        fetch_state = if view.external_fetch_enabled {
            "enabled by explicit privileged config"
        } else {
            "disabled by default"
        },
        redacted = html::clean(&view.properties_redacted, 8192),
    );
    render_server(
        &state,
        &identity,
        &principal,
        &format!("Resource Packs Manager · {server_id}"),
        "servers",
        &server_id,
        "resource-packs",
        &content,
    )
    .into_response()
}

async fn api_resourcepacks_view(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) = require_server_permission(
        &state,
        &principal,
        Permission::PanelResourcepacksRead,
        &server_id,
    ) {
        return res;
    }
    match state.resourcepacks_view(&server_id) {
        Ok(view) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "resourcepacks": view })),
        )
            .into_response(),
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            api_error(status, e.code.as_str(), &e.message)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackUploadBody {
    filename: String,
    content_b64: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    base_sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn resourcepacks_upload_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackUploadBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack upload request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "resourcepacks.panel".into(),
        action_id: "upload".into(),
        kind: wire::ActionKind::ResourcePackUpload,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ResourcePackUpload {
            server_id,
            filename: body.filename,
            content_b64: body.content_b64,
            sha256: body.sha256,
            base_sha256: body.base_sha256,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

async fn finish_action_response(
    state: &Arc<AppState>,
    principal: &Principal,
    request: &ActionRequest,
) -> Response {
    let outcome = state
        .execute_mutation_async(principal.clone(), request.clone(), None)
        .await;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(outcome.body)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackActivateBody {
    #[serde(alias = "pack_id")]
    version_id: String,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    require_resource_pack: Option<bool>,
    #[serde(default)]
    base_sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn resourcepacks_activate_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackActivateBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack activate request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "resourcepacks.panel".into(),
        action_id: "activate".into(),
        kind: wire::ActionKind::ResourcePackActivate,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ResourcePackActivate {
            server_id,
            version_id: body.version_id,
            prompt: body.prompt,
            require_resource_pack: body.require_resource_pack,
            base_sha256: body.base_sha256,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackExternalUrlBody {
    url: String,
    #[serde(default)]
    sha1: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    require_resource_pack: Option<bool>,
    #[serde(default)]
    base_sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn resourcepacks_external_url_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackExternalUrlBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack external URL request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "resourcepacks.panel".into(),
        action_id: "external-url".into(),
        kind: wire::ActionKind::ResourcePackExternalUrlSet,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ResourcePackExternalUrlSet {
            server_id,
            url: body.url,
            sha1: body.sha1,
            prompt: body.prompt,
            require_resource_pack: body.require_resource_pack,
            base_sha256: body.base_sha256,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackRemoveBody {
    #[serde(alias = "pack_id")]
    version_id: String,
    #[serde(default)]
    base_sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn resourcepacks_remove_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackRemoveBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack remove request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "resourcepacks.panel".into(),
        action_id: "remove".into(),
        kind: wire::ActionKind::ResourcePackRemove,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ResourcePackRemove {
            server_id,
            version_id: body.version_id,
            base_sha256: body.base_sha256,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackRollbackBody {
    snapshot_id: String,
    #[serde(default)]
    base_sha256: Option<String>,
    reason: String,
    expected_revision: u64,
    idempotency_key: String,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn resourcepacks_rollback_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackRollbackBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack rollback request body",
        );
    };
    let request = ActionRequest {
        schema_version: 1,
        panel_id: "resourcepacks.panel".into(),
        action_id: "rollback".into(),
        kind: wire::ActionKind::ResourcePackRollback,
        target: wire::ActionTarget::Server {
            server_id: server_id.clone(),
        },
        expected_revision: body.expected_revision,
        idempotency_key: body.idempotency_key,
        reason: Some(body.reason),
        step_up_token: body.step_up_token,
        input: wire::ActionInput::ResourcePackRollback {
            server_id,
            snapshot_id: body.snapshot_id,
            base_sha256: body.base_sha256,
        },
    };
    finish_action_response(&state, &principal, &request).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcePackPropertiesPreviewBody {
    #[serde(default)]
    resource_pack: Option<String>,
    #[serde(default)]
    resource_pack_sha1: Option<String>,
    #[serde(default)]
    resource_pack_prompt: Option<String>,
    #[serde(default)]
    require_resource_pack: Option<bool>,
    base_sha256: String,
}

async fn resourcepacks_properties_preview_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    body: Result<Json<ResourcePackPropertiesPreviewBody>, JsonRejection>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) = require_server_permission(
        &state,
        &principal,
        Permission::PanelResourcepacksManage,
        &server_id,
    ) {
        return res;
    }
    let Ok(Json(body)) = body else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "malformed resource pack preview request body",
        );
    };
    let patch = crate::resourcepacks::ServerPropertiesPatch {
        resource_pack: body.resource_pack,
        resource_pack_sha1: body.resource_pack_sha1,
        resource_pack_prompt: body.resource_pack_prompt,
        require_resource_pack: body.require_resource_pack,
    };
    match state.preview_resourcepack_properties(&server_id, &patch, &body.base_sha256) {
        Ok(preview) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "preview": preview })),
        )
            .into_response(),
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            api_error(status, e.code.as_str(), &e.message)
        }
    }
}

fn resourcepack_download_response(
    state: &AppState,
    principal: &Principal,
    server_id: &str,
    version_id: &str,
) -> Response {
    if state.server(server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) = require_server_permission(
        state,
        principal,
        Permission::PanelResourcepacksRead,
        server_id,
    ) {
        return res;
    }
    match state.resourcepacks_download(server_id, version_id) {
        Ok((version, bytes)) => {
            let disposition = crate::resourcepacks::content_disposition(&version.filename);
            let Ok(disposition_value) = HeaderValue::from_str(&disposition) else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "could not encode download filename",
                );
            };
            let headers = [
                (CONTENT_TYPE, HeaderValue::from_static("application/zip")),
                (
                    axum::http::header::HeaderName::from_static("x-content-type-options"),
                    HeaderValue::from_static("nosniff"),
                ),
                (CONTENT_DISPOSITION, disposition_value),
                (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ];
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            api_error(status, e.code.as_str(), &e.message)
        }
    }
}

async fn resourcepacks_download_server_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((server_id, version_id)): Path<(String, String)>,
) -> Response {
    resourcepack_download_response(&state, &principal, &server_id, &version_id)
}

async fn resourcepacks_download_global_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(version_id): Path<String>,
) -> Response {
    let server_id = match state.resourcepack_find_server(&version_id) {
        Ok(Some(server_id)) => server_id,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "resource pack version not found",
            );
        }
        Err(e) => {
            let status =
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            return api_error(status, e.code.as_str(), &e.message);
        }
    };
    resourcepack_download_response(&state, &principal, &server_id, &version_id)
}

async fn evidence_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Response {
    let stored = state.store.get_evidence(&id);
    if let Some(record) = &stored {
        if !can_read_evidence(&state, &principal, record) {
            return forbidden_page(&state, &identity, "evidence read permission required");
        }
    } else if !can_at_network(&principal, Permission::PanelRead) {
        return forbidden_page(&state, &identity, "panel.read is required");
    }
    let mut body_html = format!(
        "<p>Evidence id <code>{}</code></p><p class=\"muted\">The local mirror does not hold this artifact's bytes in standalone mode. Evidence is hash-verified on read by the node-agent and never mutated.</p>",
        html::clean(&id, 64)
    );
    if stored.is_some() {
        match state.store.verify_evidence(&id) {
            Ok(record) => {
                let preview = String::from_utf8_lossy(&record.body);
                let text = wire::clean_text(&preview, 4096);
                body_html = format!(
                    "<p>Kind <code>{}</code> · SHA-256 <code>{}</code> · {} bytes</p>\n<pre class=\"evidence-body\">{}</pre>",
                    html::esc(&record.kind),
                    html::esc(&record.sha256),
                    record.size_bytes,
                    html::esc(&text)
                );
            }
            Err(err) => {
                let _ = state.store.append_audit(
                    "system:evidence",
                    "evidence.tamper_detected",
                    &format!(
                        "evidence {} failed integrity verification",
                        html::clean(&id, 64)
                    ),
                    Some(&format!("evidence:{id}")),
                    None,
                    None,
                    &json!({ "evidence_id": id, "error": err }).to_string(),
                );
                body_html = format!(
                    "<div class=\"badge badge-crit\">TAMPER WARNING</div>\n<p>Evidence <code>{}</code> failed SHA-256 verification and is refused for rendering.</p>",
                    html::esc(&id)
                );
            }
        }
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Evidence viewer</h1><p class=\"muted\">Immutable evidence reference · hash-verified on read · read-only</p></header>\
<section class=\"card\">{body_html}</section>"
    );
    render(&state, &identity, &principal, "Evidence", "audit", &content).into_response()
}

fn is_dev_loopback(principal: &Principal) -> bool {
    matches!(principal.method, AuthMethod::DevLoopback)
}

fn can_invite_friends(principal: &Principal, server_id: &str) -> bool {
    let target = TargetScope::Server {
        server_id: server_id.to_string(),
        node_id: None,
    };
    principal
        .grants
        .iter()
        .any(|g| g.role.rank() >= Role::Admin.rank() && g.scope.covers(&target))
}

fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn server_port_from_properties(state: &AppState, server_id: &str) -> u16 {
    let path = state.server_dir(server_id).join("server.properties");
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return 25565;
    };
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return 25565;
    }
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return 25565;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) else {
            continue;
        };
        if key.trim() == "server-port"
            && let Ok(port) = value.trim().parse::<u16>()
            && port > 0
        {
            return port;
        }
    }
    25565
}

fn copy_button(value: &str, label: &str) -> String {
    format!(
        "<button type=\"button\" class=\"btn-secondary btn-sm\" data-copy=\"{}\">{}</button>",
        html::esc(value),
        html::esc(label)
    )
}

async fn invite_friends_card(
    state: &Arc<AppState>,
    principal: &Principal,
    server_id: &str,
    server: &crate::state::ServerInfo,
) -> String {
    if !can_invite_friends(principal, server_id) {
        return String::new();
    }
    let port = server_port_from_properties(state, server_id);
    let online = matches!(server.status.as_str(), "running" | "online");
    let status_badge = if online {
        html::badge("ok", "online")
    } else {
        html::badge("unknown", "offline")
    };
    let lan_html = match detect_lan_ipv4() {
        Some(ip) => {
            let url = format!("http://{ip}:{port}");
            format!(
                "<div class=\"invite-row\"><span class=\"invite-label\">LAN</span> <code>{}</code> {}</div>",
                html::esc(&url),
                copy_button(&url, "Copy LAN address")
            )
        }
        None => "<div class=\"invite-row\"><span class=\"invite-label\">LAN</span> <span class=\"muted\">no active LAN IPv4 interface detected</span></div>".to_string(),
    };
    let tailscale_html = match crate::identity::local_tailscale_ip(&state.cfg.tailscale_socket).await {
        Some(ip) => {
            let url = format!("http://{ip}:{port}");
            format!(
                "<div class=\"invite-row\"><span class=\"invite-label\">Tailscale</span> <code>{}</code> {}</div>",
                html::esc(&url),
                copy_button(&url, "Copy Tailscale address")
            )
        }
        None => "<div class=\"invite-row\"><span class=\"invite-label\">Tailscale</span> <span class=\"muted\">not detected</span></div>".to_string(),
    };
    format!(
        "<section class=\"card invite-card\" id=\"invite-friends\"><div class=\"card-head\"><h2>Invite Friends</h2>{status_badge}</div>\
<p class=\"muted\">Share this server with friends. Port {port} from <code>server.properties</code>.</p>\
{lan_html}{tailscale_html}</section>"
    )
}

fn can_at_server(
    state: &AppState,
    principal: &Principal,
    permission: Permission,
    server_id: &str,
) -> bool {
    let target = TargetScope::Server {
        server_id: server_id.to_string(),
        node_id: state.server(server_id).map(|s| s.node_id.clone()),
    };
    crate::rbac::authorize(&principal.grants, permission, &target).is_ok()
}

fn has_any_permission(state: &AppState, principal: &Principal, permission: Permission) -> bool {
    if crate::rbac::authorize(&principal.grants, permission, &TargetScope::Network).is_ok() {
        return true;
    }
    state
        .servers()
        .into_iter()
        .any(|s| can_at_server(state, principal, permission, &s.server_id))
}

fn report_entry_json(
    store: &crate::store::Store,
    report: &e1e::ReportRecord,
    now: u64,
    include_context: bool,
) -> serde_json::Value {
    let mut value = json!({
        "report_id": report.report_id,
        "server_id": report.server_id,
        "source_plugin": report.source_plugin,
        "reporter_id": report.reporter_id,
        "reporter_name": report.reporter_name,
        "subject_player_id": report.subject_player_id,
        "subject_name": report.subject_name,
        "category": report.category,
        "reason": report.reason,
        "priority": report.priority,
        "state": report.state,
        "assigned_to": report.assigned_to,
        "escalated_to": report.escalated_to,
        "disposition": report.disposition,
        "close_reason": report.close_reason,
        "revision": report.revision,
        "created_at_ms": report.created_at_ms,
        "first_response_at_ms": report.first_response_at_ms,
        "closed_at_ms": report.closed_at_ms,
        "updated_at_ms": report.updated_at_ms,
        "sla": report.sla(now),
        "snapshot_evidence": report.snapshot_evidence,
        "evidence": report.evidence,
        "comments": report.comments,
    });
    if include_context {
        match e1e::load_frozen_context(store, report) {
            Ok(ctx) => {
                value["frozen_context"] = serde_json::to_value(&ctx).unwrap_or_default();
                value["tamper_warning"] = Value::Null;
            }
            Err(err) => {
                value["frozen_context"] = Value::Null;
                value["tamper_warning"] = json!(err);
            }
        }
    }
    value
}

#[derive(Deserialize)]
struct ReportsQuery {
    state: Option<String>,
    server_id: Option<String>,
    player_id: Option<String>,
    q: Option<String>,
}

async fn reports_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<ReportsQuery>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelReportsRead) {
        return forbidden_page(&state, &identity, "panel.reports.read is required");
    }
    let now = now_ms();
    let mut reports = state.reports();
    reports.retain(|r| {
        can_at_server(
            &state,
            &principal,
            Permission::PanelReportsRead,
            &r.server_id,
        )
    });
    if let Some(s) = &query.state {
        reports.retain(|r| r.state.as_str() == s.as_str());
    }
    if let Some(s) = &query.server_id {
        reports.retain(|r| &r.server_id == s);
    }
    if let Some(p) = &query.player_id {
        reports.retain(|r| &r.subject_player_id == p || &r.reporter_id == p);
    }
    if let Some(q) = &query.q {
        let needle = q.to_lowercase();
        reports.retain(|r| {
            r.reason.to_lowercase().contains(&needle)
                || r.subject_name.to_lowercase().contains(&needle)
                || r.report_id.to_lowercase().contains(&needle)
        });
    }
    let mut sections = String::new();
    for st in [
        e1e::ReportState::New,
        e1e::ReportState::Claimed,
        e1e::ReportState::Escalated,
        e1e::ReportState::Closed,
    ] {
        let rows: String = reports
            .iter()
            .filter(|r| r.state == st)
            .map(|r| {
                let sla = r.sla(now);
                format!(
                    "<tr><td><a href=\"/reports/{id}\">{id}</a></td><td>{subject}</td><td>{category}</td><td>{priority:?}</td><td>{assigned}</td><td>{} min</td><td>{overdue}</td></tr>",
                    sla.age_ms / 60_000,
                    id = html::esc(&r.report_id),
                    subject = html::clean(&r.subject_name, 64),
                    category = html::clean(&r.category, 32),
                    priority = r.priority,
                    assigned = html::clean(r.assigned_to.as_deref().unwrap_or("unclaimed"), 64),
                    overdue = if sla.first_response_overdue || sla.resolution_overdue {
                        html::badge("crit", "SLA overdue")
                    } else {
                        html::badge("ok", "on track")
                    }
                )
            })
            .collect();
        if rows.is_empty() {
            continue;
        }
        sections.push_str(&format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>{}</h2><span class=\"muted\">{} report(s)</span></div><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Report</th><th scope=\"col\">Subject</th><th scope=\"col\">Type</th><th scope=\"col\">Priority</th><th scope=\"col\">Assigned</th><th scope=\"col\">SLA age</th><th scope=\"col\">Status</th></tr></thead><tbody>{rows}</tbody></table></div></section>",
            st.as_str().to_uppercase(),
            reports.iter().filter(|r| r.state == st).count()
        ));
    }
    if sections.is_empty() {
        sections = "<section class=\"card\"><p class=\"empty-state\">No reports match the current filters.</p></section>".into();
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Reports Triage</h1><p class=\"muted\">Unified /report inbox · immutable frozen context · RBAC + revision checked actions</p></header>{sections}"
    );
    render(
        &state,
        &identity,
        &principal,
        "Reports Triage",
        "reports",
        &content,
    )
    .into_response()
}

async fn report_detail_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(report_id): Path<String>,
) -> Response {
    let Some(report) = state.report(&report_id) else {
        return not_found_page(&state, &identity, "unknown report");
    };
    if !can_at_server(
        &state,
        &principal,
        Permission::PanelReportsRead,
        &report.server_id,
    ) {
        return forbidden_page(&state, &identity, "panel.reports.read is required");
    }
    let now = now_ms();
    let sla = report.sla(now);
    let context_html = match e1e::load_frozen_context(&state.store, &report) {
        Ok(ctx) => {
            let mut out = format!(
                "<p>Frozen at {} · <code>{}</code></p>",
                html::esc(&html::fmt_ts(ctx.captured_at_ms)),
                html::esc(&report.snapshot_evidence.id)
            );
            for (name, src) in [
                ("Chat", &ctx.chat),
                ("Inventory", &ctx.inventory),
                ("Location", &ctx.location),
                ("Ping/TPS", &ctx.ping_tps),
                ("Combat log", &ctx.combat_log),
                ("CoreProtect", &ctx.coreprotect),
            ] {
                if src.is_available() {
                    let data = src.data.as_ref().map(|v| v.to_string()).unwrap_or_default();
                    out.push_str(&format!(
                        "<p>{} {} <code>{}</code></p>",
                        html::clean(name, 32),
                        html::badge("ok", "Available"),
                        html::clean(&data, 512)
                    ));
                } else {
                    out.push_str(&format!(
                        "<p>{} {} <span class=\"muted\">{}</span></p>",
                        html::clean(name, 32),
                        html::badge("crit", "Unavailable"),
                        html::clean(
                            src.reason
                                .as_deref()
                                .unwrap_or("source unavailable at capture time"),
                            160
                        )
                    ));
                }
            }
            out
        }
        Err(err) => format!(
            "<p>{} {}</p><p class=\"muted\">{}</p>",
            html::badge("crit", "TAMPER WARNING"),
            html::clean(
                "Frozen context failed SHA-256 verification and is refused for rendering.",
                200
            ),
            html::clean(&err, 200)
        ),
    };
    let mut comments = String::new();
    for c in &report.comments {
        comments.push_str(&format!(
            "<li>{} · {} · {}</li>",
            html::esc(&html::fmt_ts(c.created_at_ms)),
            html::clean(&c.actor_id, 64),
            html::clean(&c.body, 512)
        ));
    }
    let mut evidence_html = String::new();
    for ev in std::iter::once(&report.snapshot_evidence).chain(report.evidence.iter()) {
        evidence_html.push_str(&format!(
            "<li><a href=\"{}\">{}</a> · {} · {} bytes</li>",
            html::esc(&ev.viewer_href),
            html::esc(&ev.id),
            html::esc(&ev.sha256),
            ev.size_bytes
        ));
    }
    let can_triage = can_at_server(
        &state,
        &principal,
        Permission::PanelReportsTriage,
        &report.server_id,
    );
    let revision = report.revision;
    let report_target = json!({"kind": "report", "report_id": report.report_id});
    let player_target = json!({
        "kind": "player",
        "server_id": report.server_id,
        "player_id": report.subject_player_id,
    });
    let mut controls = String::new();
    if can_triage {
        controls.push_str(&action_button(
            "Claim",
            "btn-primary btn-sm",
            "reports.panel",
            "claim",
            "report_claim",
            &report.server_id,
            revision,
            json!({"kind": "report_claim", "report_id": report.report_id}),
            Some(report_target.clone()),
            "required",
            None,
            None,
        ));
        controls.push(' ');
        controls.push_str(&action_button(
            "Escalate",
            "btn-secondary btn-sm",
            "reports.panel",
            "escalate",
            "report_escalate",
            &report.server_id,
            revision,
            json!({"kind": "report_escalate", "report_id": report.report_id}),
            Some(report_target.clone()),
            "required",
            None,
            None,
        ));
        controls.push(' ');
        controls.push_str(&action_button(
            "Close",
            "btn-danger btn-sm",
            "reports.panel",
            "close",
            "report_close",
            &report.server_id,
            revision,
            json!({"kind": "report_close", "report_id": report.report_id, "disposition": "actioned"}),
            Some(report_target.clone()),
            "required",
            Some("Close this report as actioned?"),
            None,
        ));
        let comment_extra = json!({ "report_id": report.report_id });
        let mut comment_form = action_form_open(
            "stack-form",
            "reports.panel",
            "comment",
            "report_comment",
            &report.server_id,
            revision,
            Some(&report_target),
            Some(&comment_extra),
            "required",
            None,
            None,
        );
        comment_form.push_str(
            "<div class=\"field\"><label>Comment <textarea name=\"comment\" maxlength=\"1024\" required></textarea></label></div>\
<button type=\"submit\" class=\"btn-secondary\">Comment</button></form>",
        );
        controls.push_str(&comment_form);
    }
    let mod_controls = [
        (
            "Warn",
            "warn",
            "Warn",
            Permission::PanelModerationKick,
            None,
        ),
        (
            "Kick",
            "kick",
            "Kick",
            Permission::PanelModerationKick,
            None,
        ),
        (
            "Mute",
            "mute",
            "Mute",
            Permission::PanelModerationMute,
            Some(600u32),
        ),
        (
            "Tempban",
            "tempban",
            "Tempban",
            Permission::PanelModerationBan,
            Some(3600u32),
        ),
        ("Ban", "ban", "Ban", Permission::PanelModerationBan, None),
    ];
    let mut punish_controls = String::new();
    for (label, op, _kind_suffix, perm, duration) in mod_controls {
        if !can_at_server(&state, &principal, perm, &report.server_id) {
            continue;
        }
        let ability = match op {
            "warn" => "moderation_warn",
            "kick" => "moderation_kick",
            "mute" => "moderation_mute",
            "tempban" => "moderation_tempban",
            "ban" => "moderation_ban",
            _ => "moderation_warn",
        };
        punish_controls.push_str(&action_button(
            &format!("Punish · {label}"),
            if op == "ban" || op == "tempban" {
                "btn-danger btn-sm"
            } else {
                "btn-secondary btn-sm"
            },
            "moderation.panel",
            "moderate",
            ability,
            &report.server_id,
            state.revision_for(&format!("moderation:{}", report.server_id)),
            json!({
                "kind": "moderation",
                "player_id": report.subject_player_id,
                "op": op,
                "duration_secs": duration,
            }),
            Some(player_target.clone()),
            "required",
            Some("Apply this moderation punishment?"),
            None,
        ));
        punish_controls.push(' ');
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Report {}</h1><p class=\"muted\">revision {} · state {}</p></header>\
<section class=\"card\"><div class=\"card-head\"><h2>Triage controls</h2></div><div class=\"action-toolbar\">{controls}</div></section>\
<section class=\"card\"><h2>Summary</h2><dl class=\"kv\"><dt>Server</dt><dd>{}</dd><dt>Reporter</dt><dd>{}</dd><dt>Subject</dt><dd>{} <a href=\"/servers/{}/players/{}\">Player 360</a></dd><dt>Category</dt><dd>{}</dd><dt>Priority</dt><dd>{:?}</dd><dt>Reason</dt><dd>{}</dd><dt>Assigned</dt><dd>{}</dd><dt>Created</dt><dd>{}</dd><dt>SLA age</dt><dd>{} min (first response overdue: {}, resolution overdue: {})</dd><dt>Disposition</dt><dd>{}</dd></dl></section>\
<section class=\"card\"><h2>Frozen context</h2>{}</section>\
<section class=\"card\"><h2>Evidence (immutable)</h2><ul>{}</ul></section>\
<section class=\"card\"><h2>Comments (append-only)</h2><ul>{}</ul></section>\
<section class=\"card\"><h2>Punish</h2><div class=\"action-toolbar\">{punish_controls}</div><p class=\"muted\">Typed moderation actions are RBAC-gated and audited; use reason: {}</p></section>",
        html::esc(&report.report_id),
        report.revision,
        report.state.as_str(),
        html::esc(&report.server_id),
        html::clean(&report.reporter_name, 64),
        html::clean(&report.subject_name, 64),
        html::esc(&report.server_id),
        html::esc(&report.subject_player_id),
        html::clean(&report.category, 32),
        report.priority,
        html::clean(&report.reason, 400),
        html::clean(report.assigned_to.as_deref().unwrap_or("unclaimed"), 64),
        html::esc(&html::fmt_ts(report.created_at_ms)),
        sla.age_ms / 60_000,
        sla.first_response_overdue,
        sla.resolution_overdue,
        html::clean(
            report
                .disposition
                .map(|d| format!("{d:?}"))
                .as_deref()
                .unwrap_or("open"),
            32
        ),
        context_html,
        evidence_html,
        if comments.is_empty() {
            "<li class=\"muted\">none</li>".into()
        } else {
            comments
        },
        html::clean(&report.reason, 120)
    );
    render(&state, &identity, &principal, "Report", "reports", &content).into_response()
}

async fn anticheat_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelAnticheatRead) {
        return forbidden_page(&state, &identity, "panel.anticheat.read is required");
    }
    let now = now_ms();
    let allowed: Vec<String> = state
        .servers()
        .into_iter()
        .filter(|s| {
            can_at_server(
                &state,
                &principal,
                Permission::PanelAnticheatRead,
                &s.server_id,
            )
        })
        .map(|s| s.server_id.clone())
        .collect();
    let groups: Vec<_> = state.anticheat_groups_for_servers(&allowed);
    let rows: String = groups
        .iter()
        .map(|g| {
            let can_review = can_at_server(
                &state,
                &principal,
                Permission::PanelAnticheatReview,
                &g.server_id,
            );
            let actions = if can_review {
                let target = json!({
                    "kind": "player",
                    "server_id": g.server_id,
                    "player_id": g.suspect_id,
                });
                let revision = state.revision_for(&format!("anticheat:{}", g.group_key));
                let mut controls = String::new();
                for (label, decision, class, confirm) in [
                    ("Confirm", "confirmed", "btn-danger btn-sm", Some("Confirm this anti-cheat verdict?")),
                    ("Dismiss", "false_positive", "btn-secondary btn-sm", None),
                    ("Escalate", "inconclusive", "btn-secondary btn-sm", None),
                ] {
                    controls.push_str(&action_button(
                        label,
                        class,
                        "anticheat.panel",
                        "decide",
                        "anticheat_decision",
                        &g.server_id,
                        revision,
                        json!({
                            "kind": "anticheat_decision",
                            "item_id": g.group_key,
                            "decision": decision,
                            "evidence_ids": [],
                        }),
                        Some(target.clone()),
                        "required",
                        confirm,
                        None,
                    ));
                    controls.push(' ');
                }
                format!("<td><div class=\"action-toolbar\">{controls}</div></td>")
            } else {
                "<td class=\"muted\">read-only</td>".into()
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{} → {}</td><td>{} ms</td><td>{:.1}</td><td>{}</td><td>{}</td>{actions}</tr>",
                html::clean(&g.suspect_name, 64),
                html::esc(&g.server_id),
                html::clean(&g.check, 64),
                g.count,
                html::esc(&html::fmt_ts(g.first_seen_ms)),
                html::esc(&html::fmt_ts(g.last_seen_ms)),
                g.ping_ms,
                g.tps,
                html::clean(&g.latest_detail, 120),
                g.verdict.map(|v| html::badge("warn", v.as_str())).unwrap_or_else(|| html::badge("unknown", "unreviewed"))
            )
        })
        .collect();
    let rows = if rows.is_empty() {
        "<tr><td colspan=\"10\" class=\"muted\">No anti-cheat evidence groups in your scope.</td></tr>".to_string()
    } else {
        rows
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Anti-Cheat Evidence Queue</h1><p class=\"muted\">Human-in-the-loop review grouped by (suspect, check) · no auto-ban path · now {}</p></header>\
<section class=\"card\"><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Suspect</th><th scope=\"col\">Server</th><th scope=\"col\">Check</th><th scope=\"col\">Count</th><th scope=\"col\">First → last seen</th><th scope=\"col\">Ping</th><th scope=\"col\">TPS</th><th scope=\"col\">Latest</th><th scope=\"col\">Verdict</th><th scope=\"col\">Actions</th></tr></thead><tbody>{rows}</tbody></table></div></section>",
        html::esc(&html::fmt_ts(now))
    );
    render(
        &state,
        &identity,
        &principal,
        "Anti-Cheat Queue",
        "anticheat",
        &content,
    )
    .into_response()
}

async fn economy_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelEconomyRead) {
        return forbidden_page(&state, &identity, "panel.economy.read is required");
    }
    let now = now_ms();
    let health = state.economy_health(now);
    let top_balances: String = health
        .top_balances
        .iter()
        .map(|a| {
            format!(
                "<tr><td><a href=\"/servers/smp-main/players/{}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                html::esc(&a.player_id),
                html::clean(&a.name, 64),
                a.balance,
                a.created_at_ms >= now.saturating_sub(24 * 3600 * 1000)
            )
        })
        .collect();
    let top_transfers: String = health
        .top_transfers
        .iter()
        .map(|t| {
            format!(
                "<tr><td>{}</td><td>{} → {}</td><td>{}</td><td><code>{}</code></td></tr>",
                html::clean(&t.id, 64),
                html::esc(&t.from_player_id),
                html::esc(&t.to_player_id),
                t.amount,
                html::clean(&t.escrow_key, 64)
            )
        })
        .collect();
    let anomalies: String = health
        .anomalies
        .iter()
        .map(|a| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/evidence/{}\">evidence</a></td></tr>",
                html::clean(&a.anomaly.anomaly_id, 64),
                html::clean(&a.anomaly.kind, 64),
                html::clean(&a.anomaly.player_name, 64),
                html::clean(&a.anomaly.summary, 160),
                a.linked_case_id
                    .as_deref()
                    .map(|c| format!("<a href=\"/economy/cases/{}\">{}</a>", html::esc(c), html::esc(c)))
                    .unwrap_or_else(|| html::badge("warn", "unlinked")),
                html::esc(&a.anomaly.evidence.id)
            )
        })
        .collect();
    let cases: String = health
        .cases
        .iter()
        .map(|c| {
            format!(
                "<tr><td><a href=\"/economy/cases/{id}\">{id}</a></td><td>{title}</td><td>{status}</td><td>{subject}</td><td>{rev}</td></tr>",
                id = html::esc(&c.case_id),
                title = html::clean(&c.title, 120),
                status = c.status.as_str(),
                subject = html::esc(&c.subject_player_id),
                rev = c.revision
            )
        })
        .collect();
    let top_balances = if top_balances.is_empty() {
        "<tr><td colspan=\"3\" class=\"muted\">No economy accounts recorded yet.</td></tr>"
            .to_string()
    } else {
        top_balances
    };
    let top_transfers = if top_transfers.is_empty() {
        "<tr><td colspan=\"4\" class=\"muted\">No economy transfers recorded yet.</td></tr>"
            .to_string()
    } else {
        top_transfers
    };
    let anomalies = if anomalies.is_empty() {
        "<tr><td colspan=\"6\" class=\"muted\">No economy anomalies detected.</td></tr>".to_string()
    } else {
        anomalies
    };
    let cases = if cases.is_empty() {
        "<tr><td colspan=\"5\" class=\"muted\">No economy cases opened yet.</td></tr>".to_string()
    } else {
        cases
    };
    let checks: String = health
        .conservation_checks
        .iter()
        .map(|c| {
            format!(
                "<li>{} {} — {}</li>",
                if c.ok {
                    html::badge("ok", "pass")
                } else {
                    html::badge("crit", "fail")
                },
                html::clean(&c.name, 64),
                html::clean(&c.detail, 160)
            )
        })
        .collect();
    let content = format!(
        "<header class=\"page-head\"><h1>Economy Health &amp; Dupe Monitor</h1><p class=\"muted\">Read-only ledger monitor · no automatic balance or item mutation</p></header>\
<div class=\"kpi-row\">{}{}{}</div>\
<section class=\"card\"><h2>Conservation checks</h2><ul>{}</ul></section>\
<section class=\"card\"><h2>Top balances</h2><table class=\"data-table\"><thead><tr><th>Player</th><th>Balance</th><th>New account</th></tr></thead><tbody>{}</tbody></table></section>\
<section class=\"card\"><h2>Top transfers</h2><table class=\"data-table\"><thead><tr><th>Transfer</th><th>Flow</th><th>Amount</th><th>Escrow key</th></tr></thead><tbody>{}</tbody></table></section>\
<section class=\"card\"><h2>Anomalies → EconomyCase</h2><table class=\"data-table\"><thead><tr><th>Anomaly</th><th>Kind</th><th>Player</th><th>Summary</th><th>Case</th><th>Evidence</th></tr></thead><tbody>{}</tbody></table></section>\
<section class=\"card\"><h2>Economy cases</h2><table class=\"data-table\"><thead><tr><th>Case</th><th>Title</th><th>Status</th><th>Subject</th><th>Revision</th></tr></thead><tbody>{}</tbody></table></section>",
        html::stat_card(
            "Total supply",
            &health.total_supply.to_string(),
            "unknown",
            "canonical ledger"
        ),
        html::stat_card(
            "Faucets",
            &health.faucet_total.to_string(),
            "unknown",
            "24h inflow"
        ),
        html::stat_card(
            "Sinks",
            &health.sink_total.to_string(),
            "unknown",
            "24h outflow"
        ),
        checks,
        top_balances,
        top_transfers,
        anomalies,
        cases
    );
    render(
        &state,
        &identity,
        &principal,
        "Economy Health",
        "economy",
        &content,
    )
    .into_response()
}

async fn economy_case_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
    Path(case_id): Path<String>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelEconomyRead) {
        return forbidden_page(&state, &identity, "panel.economy.read is required");
    }
    let Some(case) = state.economy_case(&case_id) else {
        return not_found_page(&state, &identity, "unknown economy case");
    };
    let notes: String = case
        .notes
        .iter()
        .map(|n| {
            format!(
                "<li>{} · {} · {}</li>",
                html::clean(&n.actor_id, 64),
                html::clean(&n.body, 400),
                html::esc(&html::fmt_ts(n.created_at_ms))
            )
        })
        .collect();
    let evidence: String = case
        .evidence
        .iter()
        .map(|e| {
            format!(
                "<li><a href=\"{}\">{}</a> · <code>{}</code></li>",
                html::esc(&e.viewer_href),
                html::esc(&e.id),
                html::esc(&e.sha256)
            )
        })
        .collect();
    let content = format!(
        "<header class=\"page-head\"><h1>EconomyCase · {}</h1><p class=\"muted\">revision {} · {}</p></header>\
<section class=\"card\"><dl class=\"kv\"><dt>Title</dt><dd>{}</dd><dt>Subject</dt><dd>{}</dd><dt>Status</dt><dd>{}</dd><dt>Owner</dt><dd>{}</dd><dt>Linked reports</dt><dd>{}</dd><dt>Linked anomalies</dt><dd>{}</dd><dt>Conclusion</dt><dd>{}</dd></dl></section>\
<section class=\"card\"><h2>Notes</h2><ul>{}</ul></section>\
<section class=\"card\"><h2>Immutable evidence</h2><ul>{}</ul></section>",
        html::esc(&case.case_id),
        case.revision,
        case.status.as_str(),
        html::clean(&case.title, 160),
        html::esc(&case.subject_player_id),
        case.status.as_str(),
        html::clean(case.owner.as_deref().unwrap_or("unassigned"), 64),
        html::esc(&case.linked_report_ids.join(", ")),
        html::esc(&case.linked_anomaly_ids.join(", ")),
        html::clean(case.conclusion.as_deref().unwrap_or("—"), 400),
        notes,
        evidence
    );
    render(
        &state,
        &identity,
        &principal,
        "EconomyCase",
        "economy",
        &content,
    )
    .into_response()
}

async fn staff_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelReportsRead) {
        return forbidden_page(&state, &identity, "panel.reports.read is required");
    }
    let now = now_ms();
    let view = state.staff_ops(now);
    let load: String = view
        .staff_load
        .iter()
        .map(|s| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::clean(&s.staff_id, 64),
                s.open,
                s.claimed,
                s.escalated,
                s.closed
            )
        })
        .collect();
    let load = if load.is_empty() {
        "<tr><td colspan=\"5\" class=\"muted\">No assigned staff load yet.</td></tr>".to_string()
    } else {
        load
    };
    let overdue: String = view
        .sla_overdue
        .iter()
        .map(|r| {
            format!(
                "<li><a href=\"/reports/{}\">{}</a> · {} · age {} min</li>",
                html::esc(&r.report_id),
                html::esc(&r.report_id),
                html::clean(&r.subject_name, 64),
                r.sla(now).age_ms / 60_000
            )
        })
        .collect();
    let aging: String = view
        .unclaimed_aging
        .iter()
        .map(|r| {
            format!(
                "<li><a href=\"/reports/{}\">{}</a> · age {} min</li>",
                html::esc(&r.report_id),
                html::esc(&r.report_id),
                r.sla(now).age_ms / 60_000
            )
        })
        .collect();
    let handover = view
        .handover
        .as_ref()
        .map(|h| {
            format!(
                "<p>revision {} · {} · {}</p><p>{}</p><ul>{}</ul>",
                h.revision,
                html::clean(&h.actor_id, 64),
                html::esc(&html::fmt_ts(h.written_at_ms)),
                html::clean(&h.note, 2000),
                h.unresolved_items
                    .iter()
                    .map(|i| format!("<li>{}</li>", html::clean(i, 200)))
                    .collect::<String>()
            )
        })
        .unwrap_or_else(|| "<p class=\"muted\">No handover note yet.</p>".into());
    let content = format!(
        "<header class=\"page-head\"><h1>Staff Ops · SLA &amp; Shift Handover</h1><p class=\"muted\">Deterministic SLA timers · unclaimed aging · staff load</p></header>\
<section class=\"card\"><h2>Staff load</h2><table class=\"data-table\"><thead><tr><th>Staff</th><th>Open</th><th>Claimed</th><th>Escalated</th><th>Closed</th></tr></thead><tbody>{load}</tbody></table></section>\
<section class=\"card\"><h2>SLA overdue</h2><ul>{overdue}</ul></section>\
<section class=\"card\"><h2>Unclaimed aging</h2><ul>{aging}</ul></section>\
<section class=\"card\"><h2>Shift handover</h2>{handover}</section>"
    );
    render(
        &state,
        &identity,
        &principal,
        "Staff Ops",
        "staff",
        &content,
    )
    .into_response()
}

async fn appeals_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelAppealsHandle) {
        return forbidden_page(&state, &identity, "panel.appeals.handle is required");
    }
    let rows: String = state
        .appeals()
        .iter()
        .map(|a| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::esc(&a.appeal_id),
                html::clean(&a.player_name, 64),
                html::esc(&a.punishment_id),
                html::clean(&a.state, 32),
                html::clean(a.decision.map(|d| d.as_str()).unwrap_or("pending"), 32)
            )
        })
        .collect();
    let rows = if rows.is_empty() {
        "<tr><td colspan=\"5\" class=\"muted\">No appeals recorded yet.</td></tr>".to_string()
    } else {
        rows
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Appeals Desk v2</h1><p class=\"muted\">Typed uphold/reduce/revoke decisions with mandatory reason and audit</p></header>\
<section class=\"card\"><table class=\"data-table\"><thead><tr><th>Appeal</th><th>Player</th><th>Punishment</th><th>State</th><th>Decision</th></tr></thead><tbody>{rows}</tbody></table></section>"
    );
    render(
        &state,
        &identity,
        &principal,
        "Appeals Desk",
        "appeals",
        &content,
    )
    .into_response()
}

async fn liveops_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !can_at_network(&principal, Permission::PanelLiveopsManage) {
        return forbidden_page(&state, &identity, "panel.liveops.manage is required");
    }
    let rows: String = state
        .liveops_schedules()
        .iter()
        .map(|s| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html::esc(&s.schedule_id),
                html::esc(&s.server_id),
                html::esc(&html::fmt_ts(s.at_ms)),
                html::clean(&s.timezone, 64),
                html::clean(&format!("{:?}", s.action), 64),
                html::clean(&s.status, 32)
            )
        })
        .collect();
    let rows = if rows.is_empty() {
        "<tr><td colspan=\"6\" class=\"muted\">No live-ops schedules configured yet.</td></tr>"
            .to_string()
    } else {
        rows
    };
    let content = format!(
        "<header class=\"page-head\"><h1>Live-Ops Scheduler</h1><p class=\"muted\">Typed actions only · timezone validated · revisioned cancel · never arbitrary commands</p></header>\
<section class=\"card\"><table class=\"data-table\"><thead><tr><th>Schedule</th><th>Server</th><th>At</th><th>Timezone</th><th>Action</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table></section>"
    );
    render(
        &state, &identity, &principal, "Live-Ops", "liveops", &content,
    )
    .into_response()
}

async fn api_reports(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<ReportsQuery>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelReportsRead) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.reports.read is required",
        );
    }
    let now = now_ms();
    let mut reports = state.reports();
    reports.retain(|r| {
        can_at_server(
            &state,
            &principal,
            Permission::PanelReportsRead,
            &r.server_id,
        )
    });
    if let Some(s) = &query.state {
        reports.retain(|r| r.state.as_str() == s.as_str());
    }
    if let Some(s) = &query.server_id {
        reports.retain(|r| &r.server_id == s);
    }
    if let Some(p) = &query.player_id {
        reports.retain(|r| &r.subject_player_id == p || &r.reporter_id == p);
    }
    if let Some(q) = &query.q {
        let needle = q.to_lowercase();
        reports.retain(|r| {
            r.reason.to_lowercase().contains(&needle)
                || r.subject_name.to_lowercase().contains(&needle)
        });
    }
    let entries: Vec<Value> = reports
        .iter()
        .map(|r| report_entry_json(&state.store, r, now, false))
        .collect();
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "now_ms": now, "reports": entries })),
    )
        .into_response()
}

async fn api_report_detail(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(report_id): Path<String>,
) -> Response {
    let Some(report) = state.report(&report_id) else {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown report");
    };
    if !can_at_server(
        &state,
        &principal,
        Permission::PanelReportsRead,
        &report.server_id,
    ) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.reports.read is required",
        );
    }
    let value = report_entry_json(&state.store, &report, now_ms(), true);
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "report": value })),
    )
        .into_response()
}

async fn api_anticheat(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if !has_any_permission(&state, &principal, Permission::PanelAnticheatRead) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.anticheat.read is required",
        );
    }
    let allowed: Vec<String> = state
        .servers()
        .into_iter()
        .filter(|s| {
            can_at_server(
                &state,
                &principal,
                Permission::PanelAnticheatRead,
                &s.server_id,
            )
        })
        .map(|s| s.server_id.clone())
        .collect();
    let groups: Vec<_> = state.anticheat_groups_for_servers(&allowed);
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "auto_ban": false, "groups": groups })),
    )
        .into_response()
}

async fn api_economy(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelEconomyRead) {
        return res;
    }
    let health = state.economy_health(now_ms());
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "health": health })),
    )
        .into_response()
}

async fn api_economy_case(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(case_id): Path<String>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelEconomyRead) {
        return res;
    }
    match state.economy_case(&case_id) {
        Some(case) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "case": case })),
        )
            .into_response(),
        None => api_error(StatusCode::NOT_FOUND, "not_found", "unknown economy case"),
    }
}

async fn api_staff(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelReportsRead) {
        return res;
    }
    let view = state.staff_ops(now_ms());
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "staff": view })),
    )
        .into_response()
}

async fn api_appeals(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelAppealsHandle) {
        return res;
    }
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "appeals": state.appeals() })),
    )
        .into_response()
}

async fn api_liveops(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelLiveopsManage) {
        return res;
    }
    (
        StatusCode::OK,
        Json(json!({ "schema_version": 1, "schedules": state.liveops_schedules() })),
    )
        .into_response()
}

async fn api_player360(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((server_id, player_id)): Path<(String, String)>,
) -> Response {
    if !state.players.contains_key(&server_id) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if !is_dev_loopback(&principal)
        && !can_at_server(&state, &principal, Permission::PanelPlayersRead, &server_id)
    {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "panel.players.read is required",
        );
    }
    let allow_unmasked = state.has_unmask_permission(&principal, &server_id);
    match state.player360(&server_id, &player_id, allow_unmasked) {
        Some(view) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "player": view })),
        )
            .into_response(),
        None => api_error(StatusCode::NOT_FOUND, "not_found", "unknown player"),
    }
}

async fn api_evidence(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Response {
    match state.store.get_evidence(&id) {
        None => api_error(StatusCode::NOT_FOUND, "not_found", "evidence not found"),
        Some(record) => {
            if !can_read_evidence(&state, &principal, &record) {
                return api_error(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "evidence read permission required",
                );
            }
            match state.store.verify_evidence(&id) {
                Ok(record) => {
                    let body = String::from_utf8_lossy(&record.body);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "schema_version": 1,
                            "verified": true,
                            "evidence_id": record.id,
                            "kind": record.kind,
                            "sha256": record.sha256,
                            "size_bytes": record.size_bytes,
                            "media_type": record.media_type,
                            "body": wire::clean_text(&body, 16384),
                        })),
                    )
                        .into_response()
                }
                Err(err) => {
                    let _ = state.store.append_audit(
                    "system:evidence",
                    "evidence.tamper_detected",
                    &format!("evidence {} failed integrity verification", wire::clean_text(&id, 64)),
                    Some(&format!("evidence:{id}")),
                    None,
                    None,
                    &json!({ "evidence_id": id, "expected_sha256": record.sha256, "error": err }).to_string(),
                );
                    api_error(
                        StatusCode::CONFLICT,
                        "evidence_tampered",
                        "evidence hash mismatch; content refused",
                    )
                }
            }
        }
    }
}

fn can_at_network(principal: &Principal, permission: Permission) -> bool {
    crate::rbac::authorize(&principal.grants, permission, &TargetScope::Network).is_ok()
}

fn can_read_panel_snapshot(
    state: &AppState,
    principal: &Principal,
    snap: &crate::store::SnapshotRow,
) -> bool {
    if let Some(server_id) = snap.server_id.as_deref() {
        return can_at_server(state, principal, Permission::PanelRead, server_id);
    }
    if let Some(node_id) = snap.node_id.as_deref() {
        return crate::rbac::authorize(
            &principal.grants,
            Permission::PanelRead,
            &TargetScope::Node {
                node_id: node_id.to_string(),
            },
        )
        .is_ok();
    }
    can_at_network(principal, Permission::PanelRead)
}

fn evidence_permission(kind: &str) -> Permission {
    match kind {
        "audit_event" => Permission::PanelAuditRead,
        "report_snapshot" => Permission::PanelReportsRead,
        "inventory_snapshot" => Permission::PanelInvseeRead,
        "chunk_snapshot" | "world_snapshot" => Permission::PanelChunksRead,
        "combat_log_slice" => Permission::PanelAnticheatRead,
        "market_ledger_slice" => Permission::PanelEconomyRead,
        "console_capture" => Permission::PanelLogsRead,
        "config_snapshot" => Permission::PanelConfigRead,
        "backup_manifest" => Permission::PanelBackupRead,
        "permission_snapshot" => Permission::PanelPermsRead,
        "crash_dump" => Permission::PanelHostRead,
        "proxy_event" => Permission::PanelProxyRead,
        "player_profile_snapshot" => Permission::PanelPlayersRead,
        _ => Permission::PanelAuditRead,
    }
}

fn can_read_evidence(
    state: &AppState,
    principal: &Principal,
    record: &crate::store::EvidenceRecord,
) -> bool {
    let permission = evidence_permission(&record.kind);
    match record.server_id.as_deref() {
        Some(server_id) => can_at_server(state, principal, permission, server_id),
        None => can_at_network(principal, permission),
    }
}

fn can_read_node(principal: &Principal, node_id: &str) -> bool {
    crate::rbac::authorize(
        &principal.grants,
        Permission::PanelHostRead,
        &TargetScope::Node {
            node_id: node_id.to_string(),
        },
    )
    .is_ok()
}

fn can_read_server(principal: &Principal, server: &crate::state::ServerInfo) -> bool {
    crate::rbac::authorize(
        &principal.grants,
        Permission::PanelMetricsRead,
        &TargetScope::Server {
            server_id: server.server_id.clone(),
            node_id: Some(server.node_id.clone()),
        },
    )
    .is_ok()
}

fn visible_doctor(
    state: &AppState,
    principal: &Principal,
    server_id: Option<&str>,
) -> Vec<crate::doctor::Incident> {
    state
        .doctor
        .iter()
        .filter(|inc| match server_id {
            Some(sid) => inc.server_id.as_deref() == Some(sid),
            None => match inc.server_id.as_deref() {
                Some(sid) => state
                    .server(sid)
                    .is_some_and(|s| can_read_server(principal, &s)),
                None => true,
            },
        })
        .cloned()
        .collect()
}

fn visible_doctor_for_node(
    state: &AppState,
    principal: &Principal,
    node_id: &str,
) -> Vec<crate::doctor::Incident> {
    state
        .doctor
        .iter()
        .filter(|inc| {
            inc.server_id.as_deref().is_some_and(|sid| {
                state
                    .server(sid)
                    .is_some_and(|s| s.node_id == node_id && can_read_server(principal, &s))
            })
        })
        .cloned()
        .collect()
}

fn can_read_proxy(principal: &Principal, proxy_id: &str) -> bool {
    crate::rbac::authorize(
        &principal.grants,
        Permission::PanelProxyRead,
        &TargetScope::Proxy {
            proxy_id: proxy_id.to_string(),
        },
    )
    .is_ok()
}

fn forbidden_page(state: &AppState, identity: &Identity, message: &str) -> Response {
    let content = format!(
        "<section class=\"card\"><h1>403 · Forbidden</h1><p>{}</p><p><a href=\"/\">Back to Flight Board</a></p></section>",
        html::clean(message, 200)
    );
    (
        StatusCode::FORBIDDEN,
        render_restricted(state, identity, "Forbidden", &content),
    )
        .into_response()
}

async fn node_agent_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let node_id = header("x-sunrise-node-id").unwrap_or_default();
    let signature = header("x-sunrise-signature");
    match state.ingest_heartbeat(node_id.trim(), signature.as_deref(), &body) {
        Ok(ack) => (
            StatusCode::OK,
            Json(json!({ "schema_version": 1, "ack": ack })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({
                "schema_version": 1,
                "code": err.code,
                "message": err.message,
            })),
        )
            .into_response(),
    }
}

async fn proxy_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    let now = now_ms();
    let proxies: Vec<crate::proxy::ProxyView> = state
        .proxy_views()
        .into_iter()
        .filter(|p| can_read_proxy(&principal, &p.state.proxy_id))
        .collect();
    if !can_at_network(&principal, Permission::PanelProxyRead) && proxies.is_empty() {
        return forbidden_page(&state, &identity, "panel.proxy.read is required");
    }
    let content = format!(
        "<header class=\"page-head\"><h1>Proxy Control Room</h1><p class=\"muted\">Typed Velocity/Waterfall adapter state through the node agent. No YAML/config files are rewritten; every mutation is revisioned, reason-gated and audited.</p></header>\
{}",
        html::render_proxy_control_room(&proxies, now)
    );
    render(
        &state,
        &identity,
        &principal,
        "Proxy Control Room",
        "proxy",
        &content,
    )
    .into_response()
}

async fn restarts_page(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<Identity>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if crate::rbac::authorize(
        &principal.grants,
        Permission::PanelRead,
        &TargetScope::Network,
    )
    .is_err()
    {
        return forbidden_page(&state, &identity, "forbidden: panel.read required");
    }
    let runs = state.rolling_runs();
    let content = format!(
        "<header class=\"page-head\"><h1>Rolling Restarts</h1><p class=\"muted\">Persisted rolling restart state machine · maxUnavailable=1 · drain → save → stop → start → health probe</p></header>\
{}",
        html::render_rolling_restarts(&runs, now_ms())
    );
    render(
        &state,
        &identity,
        &principal,
        "Rolling Restarts",
        "restarts",
        &content,
    )
    .into_response()
}

// ─── JSON API ──────────────────────────────────────────────────────────────

async fn api_fleet(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Json<serde_json::Value> {
    let now = now_ms();
    let nodes: Vec<crate::fleet::FleetNodeView> = state
        .fleet_nodes()
        .into_iter()
        .filter(|n| can_read_node(&principal, &n.node_id))
        .collect();
    let servers: Vec<serde_json::Value> = state
        .servers()
        .into_iter()
        .filter(|s| can_read_server(&principal, s))
        .map(|s| {
            json!({
                "server_id": s.server_id,
                "node_id": s.node_id,
                "label": s.label,
                "status": s.status,
                "online_players": s.online_players,
                "max_players": s.max_players,
            })
        })
        .collect();
    Json(json!({
        "schema_version": 1,
        "served_at_ms": now,
        "stale_after_ms": crate::fleet::STALE_AFTER_MS,
        "nodes": nodes,
        "servers": servers,
    }))
}

async fn api_proxy(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Json<serde_json::Value> {
    let now = now_ms();
    let proxies: Vec<crate::proxy::ProxyView> = state
        .proxy_views()
        .into_iter()
        .filter(|p| can_read_proxy(&principal, &p.state.proxy_id))
        .collect();
    Json(json!({
        "schema_version": 1,
        "served_at_ms": now,
        "proxies": proxies,
    }))
}

async fn api_restarts(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(reason) = crate::rbac::authorize(
        &principal.grants,
        Permission::PanelRead,
        &TargetScope::Network,
    ) {
        return api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            &format!("forbidden: {}", reason.as_str()),
        );
    }
    let runs = state.rolling_runs();
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "served_at_ms": now_ms(),
            "runs": runs,
        })),
    )
        .into_response()
}

async fn api_health(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "schema_version": 1,
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "build_hash": state.build_hash,
        "read_only": true,
        "mode": "rbac",
        "rss_kib": host::current_rss_kib(),
        "uptime_secs": (now_ms().saturating_sub(state.started_at_ms)) / 1000,
    }))
}

async fn api_flight(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Json<serde_json::Value> {
    let now = now_ms();
    let servers: Vec<serde_json::Value> = state
        .servers()
        .into_iter()
        .filter(|s| can_read_server(&principal, s))
        .map(|s| {
            json!({
                "server_id": s.server_id,
                "node_id": s.node_id,
                "label": s.label,
                "status": s.status,
                "version": s.version,
                "online_players": s.online_players,
                "max_players": s.max_players,
                "latest": state.latest_metric(&s.server_id),
            })
        })
        .collect();
    let nodes: Vec<serde_json::Value> = state
        .nodes
        .iter()
        .filter(|n| can_read_node(&principal, &n.node_id))
        .map(|n| {
            json!({
                "node_id": n.node_id,
                "label": n.label,
                "status": n.status,
                "latest_host": state.latest_host(&n.node_id),
                "disk_forecast": state.host_forecast(&n.node_id),
            })
        })
        .collect();
    Json(json!({
        "schema_version": 1,
        "read_only": true,
        "served_at_ms": now,
        "rss_kib": host::current_rss_kib(),
        "nodes": nodes,
        "servers": servers,
        "doctor": state.doctor,
        "plugins": crate::world::PLUGIN_CATALOG.len(),
    }))
}

async fn api_panels(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Json<serde_json::Value> {
    let mut valid = Vec::new();
    let mut diagnostics = Vec::new();
    for snap in state.store.list_snapshots() {
        if !can_read_panel_snapshot(&state, &principal, &snap) {
            continue;
        }
        match parse_valid_descriptor(&snap, &state.cfg.external_link_hosts) {
            Ok(desc) => valid.push(desc),
            Err(e) => diagnostics.push(json!({ "panel_id": snap.panel_id, "error": e })),
        }
    }
    Json(json!({
        "schema_version": 1,
        "read_only": true,
        "panels": valid,
        "diagnostics": diagnostics,
    }))
}

async fn api_audit(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(res) = require_network_permission(&principal, Permission::PanelAuditRead) {
        return res;
    }
    let limit = q.limit.unwrap_or(100).min(500);
    let events = state.store.list_audit(limit, None);
    let chain_ok = state.store.verify_audit_chain();
    Json(json!({
        "schema_version": 1,
        "read_only": true,
        "chain": match chain_ok { Ok(n) => json!({"ok": true, "verified": n}), Err(e) => json!({"ok": false, "error": e}) },
        "events": events,
    }))
    .into_response()
}

async fn api_metrics(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelMetricsRead, &server_id)
    {
        return res;
    }
    Json(json!({
        "schema_version": 1,
        "read_only": true,
        "server_id": server_id,
        "samples": state.metrics_series(&server_id),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LogQuery {
    after_seq: Option<u64>,
    limit: Option<usize>,
    #[serde(default)]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct StreamQuery {
    #[serde(default)]
    csrf: Option<String>,
}

fn validate_stream_binding(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    query_csrf: Option<&str>,
) -> Result<(), Response> {
    let expected = state.cfg.public_origin.trim().trim_end_matches('/');
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches('/'));
    let fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    if fetch_site.as_deref().is_some_and(|s| s != "same-origin") {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "origin_rejected",
            "cross-site stream request rejected",
        ));
    }
    if let Some(origin) = origin
        && origin != expected
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "origin_rejected",
            "request origin check failed",
        ));
    }
    if let AuthMethod::Session { csrf_token, .. } = &principal.method {
        if origin.is_none() {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "origin_rejected",
                "stream session requests require a same-origin Origin header",
            ));
        }
        let provided = headers
            .get("x-sunrise-csrf")
            .or_else(|| headers.get("x-csrf-token"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| query_csrf.map(str::to_string))
            .unwrap_or_default();
        if provided.is_empty()
            || !crate::store::constant_time_eq(provided.as_bytes(), csrf_token.as_bytes())
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "csrf_failed",
                "stream request CSRF/session binding failed",
            ));
        }
    }
    Ok(())
}

async fn api_logs(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(q): Query<LogQuery>,
) -> Response {
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelLogsRead, &server_id)
    {
        return res;
    }
    let logs = state.store.logs_after(
        &server_id,
        q.after_seq.unwrap_or(0),
        q.limit.unwrap_or(200).min(500),
    );
    Json(json!({
        "schema_version": 1,
        "read_only": true,
        "server_id": server_id,
        "logs": logs,
    }))
    .into_response()
}

struct SseGuard(Arc<AppState>);
impl Drop for SseGuard {
    fn drop(&mut self) {
        self.0.sse_active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn acquire_sse(state: &Arc<AppState>) -> Result<SseGuard, Response> {
    let prev = state.sse_active.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_SSE_CONNECTIONS {
        state.sse_active.fetch_sub(1, Ordering::SeqCst);
        let mut res = api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many concurrent SSE sessions",
        );
        res.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("5"));
        return Err(res);
    }
    Ok(SseGuard(state.clone()))
}

type LogStreamState = (
    Arc<AppState>,
    String,
    u64,
    tokio::time::Interval,
    VecDeque<LogRecord>,
    SseGuard,
    u64,
    bool,
);

async fn api_log_stream(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(server_id): Path<String>,
    Query(q): Query<LogQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = validate_stream_binding(&state, &principal, &headers, q.csrf.as_deref()) {
        return res;
    }
    if state.server(&server_id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown server");
    }
    if let Err(res) =
        require_server_permission(&state, &principal, Permission::PanelLogsRead, &server_id)
    {
        return res;
    }
    let guard = match acquire_sse(&state) {
        Ok(g) => g,
        Err(res) => return res,
    };
    state.sync_live_logs(&server_id);
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let init: LogStreamState = (
        state,
        server_id,
        q.after_seq.unwrap_or(0),
        interval,
        VecDeque::new(),
        guard,
        0,
        false,
    );
    let stream = stream::unfold(init, |mut st| async move {
        if !st.7 {
            st.7 = true;
            let initial = st.0.store.logs_after(&st.1, st.2, 200);
            st.4.extend(initial);
            if let Some(rec) = st.4.pop_front() {
                st.2 = rec.seq;
                let data = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                let event = Event::default()
                    .event("log")
                    .id(rec.seq.to_string())
                    .data(data);
                return Some((Ok::<Event, Infallible>(event), st));
            }
            let event =
                Event::default().comment(format!("connected rss_kib={}", host::current_rss_kib()));
            return Some((Ok(event), st));
        }
        loop {
            if let Some(rec) = st.4.pop_front() {
                st.2 = rec.seq;
                let data = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                let event = Event::default()
                    .event("log")
                    .id(rec.seq.to_string())
                    .data(data);
                return Some((Ok::<Event, Infallible>(event), st));
            }
            st.3.tick().await;
            st.6 += 1;
            let logs = st.0.store.logs_after(&st.1, st.2, 50);
            if !logs.is_empty() {
                st.4.extend(logs);
                continue;
            }
            if st.6 % 20 == 0 {
                let event = Event::default()
                    .comment(format!("keep-alive rss_kib={}", host::current_rss_kib()));
                return Some((Ok(event), st));
            }
            let _ = &st.5;
        }
    });
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

async fn api_event_stream(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<StreamQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = validate_stream_binding(&state, &principal, &headers, q.csrf.as_deref()) {
        return res;
    }
    let guard = match acquire_sse(&state) {
        Ok(g) => g,
        Err(res) => return res,
    };
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let init = (state, interval, guard, principal);
    let stream = stream::unfold(init, |(state, mut interval, guard, principal)| async move {
        interval.tick().await;
        let servers: Vec<serde_json::Value> = state
            .servers()
            .into_iter()
            .filter(|s| can_read_server(&principal, s))
            .map(|s| {
                let m = state.latest_metric(&s.server_id);
                json!({
                    "server_id": s.server_id,
                    "tps": m.map(|x| x.tps),
                    "mspt": m.map(|x| x.mspt),
                    "rss_bytes": m.map(|x| x.rss_bytes),
                })
            })
            .collect();
        let payload = json!({
            "ts_ms": now_ms(),
            "rss_kib": host::current_rss_kib(),
            "servers": servers,
            "audit_events": state.store.audit_count(),
        });
        let event = Event::default().event("metrics").data(payload.to_string());
        Some((
            Ok::<Event, Infallible>(event),
            (state, interval, guard, principal),
        ))
    });
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}
