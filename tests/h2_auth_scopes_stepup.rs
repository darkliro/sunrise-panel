mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER, SET_COOKIE};
use axum::http::{Request, StatusCode};
use common::{TempDir, fixture_state, request, router, send, test_config};
use serde_json::{Value, json};
use sunrise_panel::auth::{
    SESSION_COOKIE, SESSION_COOKIE_HTTP, session_cookie_header, session_cookie_name,
};
use sunrise_panel::state::AppState;
use sunrise_panel::store::{SESSION_ABSOLUTE_TTL_SECS, step_up_fingerprint};

const ORIGIN_OK: &str = "http://127.0.0.1:8787";

fn issued(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("test", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn post_req(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::from(body.to_string())).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

fn get_with_headers(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "127.0.0.1");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::empty()).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

fn bearer(uri: &str, token: &str) -> Request<Body> {
    get_with_headers(uri, &[("authorization", &format!("Bearer {token}"))])
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

#[tokio::test]
async fn h2_login_page_and_session_flow_rotation_csrf_logout() {
    let (_dir, state) = fixture_state("h2-login");
    let app = router(state.clone());
    let admin = issued(&state, "admin", "network", "");

    // GET /login is public and renders the Dawn-themed form + token mint instructions.
    let (status, headers, page) = send(&app, request("GET", "/login")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("content-security-policy").is_some());
    assert!(page.contains("login-form"));
    assert!(page.contains("/static/app.css"));
    assert!(page.contains("/static/login.js"));
    assert!(page.contains("sunrise-panel token issue"));
    assert!(page.contains("sunrise-setup"));
    let (status, _, js) = send(&app, request("GET", "/static/login.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(js.contains("/api/v1/auth/session"));

    // Foreign Origin / cross-site rejection on login.
    let (status, _, _) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": admin }),
            &[("origin", "https://evil.example")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Wrong token -> 401, no cookie.
    let (status, headers, _) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": "sr_live_deadbeef_0000" }),
            &[("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get(SET_COOKIE).is_none());

    // Valid login: JSON body with csrf, hardened cookie without Secure over plain HTTP.
    let (status, headers, text) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": admin }),
            &[("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["role"], "admin");
    assert_eq!(body["scope"], "network");
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    assert_eq!(csrf.len(), 48);
    let set_cookie = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("Max-Age=28800"));
    assert!(!set_cookie.contains("Secure"));
    let cookie = cookie_pair(set_cookie);
    assert!(cookie.starts_with(&format!("{SESSION_COOKIE_HTTP}=")));
    let session_id = cookie.split_once('=').unwrap().1.to_string();
    assert_eq!(session_id.len(), 64);
    assert!(session_id.chars().all(|c| c.is_ascii_hexdigit()));

    // Session cookie authenticates GET routes.
    let (status, _, _) = send(
        &app,
        get_with_headers("/api/v1/flight", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Spoofed X-Forwarded-Proto must never set Secure.
    let (status, headers, _) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": admin }),
            &[("x-forwarded-proto", "https")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let spoofed = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(!spoofed.contains("Secure"));

    // Session fixation: logging in while presenting an old cookie rotates (revokes) it.
    let rotated = cookie_pair(spoofed);
    let rotated_id = rotated.split_once('=').unwrap().1.to_string();
    let (status, headers, _) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": admin }),
            &[("cookie", &rotated), ("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(rotated_id, {
        let c = cookie_pair(headers.get(SET_COOKIE).unwrap().to_str().unwrap());
        c.split_once('=').unwrap().1.to_string()
    });
    let (status, _, _) = send(
        &app,
        get_with_headers("/api/v1/flight", &[("cookie", &rotated)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Logout requires CSRF + same-origin, then immediately revokes and clears cookie.
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/auth/logout",
            &json!({}),
            &[("cookie", &cookie), ("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("csrf_failed"), "{text}");
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/auth/logout",
            &json!({}),
            &[
                ("cookie", &cookie),
                ("origin", "https://evil.example"),
                ("x-sunrise-csrf", &csrf),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("origin_rejected"), "{text}");
    let (status, headers, text) = send(
        &app,
        post_req(
            "/api/v1/auth/logout",
            &json!({}),
            &[
                ("cookie", &cookie),
                ("origin", ORIGIN_OK),
                ("sec-fetch-site", "same-origin"),
                ("x-sunrise-csrf", &csrf),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let cleared = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"));
    assert!(cleared.contains("HttpOnly"));
    let (status, _, _) = send(
        &app,
        get_with_headers("/api/v1/flight", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(state.store.get_session(&session_id).is_none());

    // Session bound CSRF is rejected on mutating cookie routes.
    let _ = session_cookie_header(&session_id, 60, false);
    let (status, _, _) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({}),
            &[("cookie", &cookie), ("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn h2_session_absolute_idle_expiry_and_secure_flag() {
    let (_dir, state) = fixture_state("h2-expiry");
    let now = sunrise_panel::store::now_ms();
    let s1 = state
        .store
        .create_session("token:abcd", "admin", "network", "", 3600)
        .unwrap();
    assert!(
        state
            .store
            .get_session_at(&s1.session_id, now + 1000)
            .is_some()
    );
    // Idle expiry: last seen touched at now+1000, then 30m+ later is rejected.
    let idle_later = now + 1000 + 30 * 60 * 1000 + 1;
    assert!(
        state
            .store
            .get_session_at(&s1.session_id, idle_later)
            .is_none()
    );

    // Absolute expiry wins even with continuous activity.
    let s2 = state
        .store
        .create_session("token:abcd", "admin", "network", "", 1)
        .unwrap();
    assert!(state.store.get_session_at(&s2.session_id, now).is_some());
    assert!(
        state
            .store
            .get_session_at(&s2.session_id, now + 1001)
            .is_none()
    );

    // Secure cookie flag comes from trusted TLS config only.
    let dir = TempDir::new("h2-tls");
    let mut cfg = test_config(&dir, true);
    cfg.tls_terminated = true;
    let state_tls = AppState::new(cfg, "test").unwrap();
    let app_tls = router(state_tls.clone());
    let token = issued(&state_tls, "admin", "network", "");
    let (status, headers, _) = send(
        &app_tls,
        post_req("/api/v1/auth/session", &json!({ "token": token }), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sc = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(sc.contains("Secure"));
    assert!(sc.contains("Max-Age=28800"));
    assert!(sc.starts_with(&format!("{SESSION_COOKIE}=")));
    assert_eq!(session_cookie_name(true), SESSION_COOKIE);
    assert_eq!(session_cookie_name(false), SESSION_COOKIE_HTTP);
    assert_eq!(SESSION_ABSOLUTE_TTL_SECS, 28800);
    // The TLS-mode cookie name authenticates over TLS; the plain-HTTP name is not accepted.
    let tls_cookie = cookie_pair(sc);
    let (status, _, _) = send(
        &app_tls,
        get_with_headers("/api/v1/audit", &[("cookie", &tls_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let wrong_name = format!("sunrise_session={}", tls_cookie.split_once('=').unwrap().1);
    let (status, _, _) = send(
        &app_tls,
        get_with_headers("/api/v1/audit", &[("cookie", &wrong_name)]),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
}

#[tokio::test]
async fn h2_login_rate_limit_backoff() {
    let (_dir, state) = fixture_state("h2-ratelimit");
    let app = router(state.clone());
    for i in 0..5 {
        let (status, _, _) = send(
            &app,
            post_req(
                "/api/v1/auth/session",
                &json!({ "token": format!("sr_live_bad{i}000_0000") }),
                &[("origin", ORIGIN_OK)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let (status, headers, _) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": "sr_live_bad0000_0000" }),
            &[("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.get(RETRY_AFTER).is_some());
}

#[tokio::test]
async fn h2_admin_network_covers_server_perms_and_server_scope_isolation() {
    let (_dir, state) = fixture_state("h2-scopes");
    let app = router(state.clone());
    let admin_net = issued(&state, "admin", "network", "");
    let admin_smp = issued(&state, "admin", "server", "smp-main");
    let bootstrap = state
        .store
        .issue_bootstrap_token("sunrise-setup-admin", "admin", "network", "", 3600)
        .unwrap()
        .0;

    let paths = [
        "/servers/smp-main/mods",
        "/servers/smp-main/datapacks",
        "/servers/smp-main/resource-packs",
        "/servers/smp-main/config",
        "/servers/smp-main/permissions",
        "/servers/smp-main/files",
        "/servers/smp-main/backups",
    ];
    for token in [&admin_net, &admin_smp] {
        for path in paths {
            let (status, _, body) = send(&app, bearer(path, token)).await;
            assert_eq!(status, StatusCode::OK, "{path} body={body}");
        }
    }
    // Bootstrap admin token can log in via session and read every server tab.
    let (status, headers, text) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": bootstrap }),
            &[("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let cookie = cookie_pair(headers.get(SET_COOKIE).unwrap().to_str().unwrap());
    for path in paths {
        let (status, _, body) = send(&app, get_with_headers(path, &[("cookie", &cookie)])).await;
        assert_eq!(status, StatusCode::OK, "{path} body={body}");
    }

    // Server(A) scope is strictly isolated from Server(B).
    for path in [
        "/servers/events/mods",
        "/servers/events/datapacks",
        "/servers/events/resource-packs",
        "/servers/events/config",
        "/servers/events/permissions",
        "/servers/events/files",
        "/servers/events/backups",
    ] {
        let (status, _, _) = send(&app, bearer(path, &admin_smp)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let (status, _, _) = send(&app, bearer(path, &admin_net)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn h2_step_up_http_issue_single_use_binding_audit_and_rate_limit() {
    let (_dir, state) = fixture_state("h2-stepup");
    let app = router(state.clone());
    let admin = issued(&state, "admin", "network", "");
    let other = issued(&state, "admin", "network", "");

    let (status, headers, text) = send(
        &app,
        post_req(
            "/api/v1/auth/session",
            &json!({ "token": admin }),
            &[("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    let cookie = cookie_pair(headers.get(SET_COOKIE).unwrap().to_str().unwrap());
    let session_id = cookie.split_once('=').unwrap().1.to_string();
    let actor_id = {
        let mut parts = admin.split('_');
        parts.next();
        parts.next();
        format!("token:{}", parts.next().unwrap())
    };

    // Session + CSRF + Origin required.
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": admin,
                "reason": "apply maintenance config",
                "action": "config_apply",
                "server_id": "smp-main",
                "revision": 1
            }),
            &[("cookie", &cookie), ("origin", ORIGIN_OK)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("csrf_failed"), "{text}");

    // Success issues a short-lived ticket bound to user/session/action/server/revision.
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": admin,
                "reason": "apply maintenance config",
                "action": "config_apply",
                "server_id": "smp-main",
                "revision": 1
            }),
            &[
                ("cookie", &cookie),
                ("origin", ORIGIN_OK),
                ("x-sunrise-csrf", &csrf),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let issued_body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(issued_body["ok"], true);
    assert!(issued_body["expires_in_secs"].as_u64().unwrap() <= 300);
    let ticket = issued_body["step_up_token"].as_str().unwrap().to_string();

    // Re-verification token must belong to the authenticated actor.
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": other,
                "reason": "steal session",
                "action": "config_apply",
                "server_id": "smp-main",
                "revision": 1
            }),
            &[
                ("cookie", &cookie),
                ("origin", ORIGIN_OK),
                ("x-sunrise-csrf", &csrf),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body={text}");
    assert!(text.contains("invalid_token"), "{text}");

    // Binding mismatch checks (wrong action / server / revision / resource).
    let fp = step_up_fingerprint("config_apply", "smp-main", None, Some(1));
    let wrong_action = state.store.consume_step_up_ticket(
        &ticket,
        &session_id,
        &actor_id,
        "config_undo",
        &fp,
        Some(1),
    );
    assert!(wrong_action.is_err());
    let wrong_server = step_up_fingerprint("config_apply", "events", None, Some(1));
    assert!(
        state
            .store
            .consume_step_up_ticket(
                &ticket,
                &session_id,
                &actor_id,
                "config_apply",
                &wrong_server,
                Some(1),
            )
            .is_err()
    );
    let wrong_revision =
        step_up_fingerprint("config_apply", "smp-main", Some("server.toml"), Some(2));
    assert!(
        state
            .store
            .consume_step_up_ticket(
                &ticket,
                &session_id,
                &actor_id,
                "config_apply",
                &wrong_revision,
                Some(2),
            )
            .is_err()
    );

    // Atomic single-use under concurrency: exactly one caller wins.
    let store = state.store.clone();
    let ticket_c = ticket.clone();
    let session_c = session_id.clone();
    let actor_c = actor_id.clone();
    let fp_c = fp.clone();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        let ticket = ticket_c.clone();
        let session = session_c.clone();
        let actor = actor_c.clone();
        let fp = fp_c.clone();
        handles.push(tokio::spawn(async move {
            store.consume_step_up_ticket(&ticket, &session, &actor, "config_apply", &fp, Some(1))
        }));
    }
    let mut wins = 0;
    for h in handles {
        if h.await.unwrap().is_ok() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    // Audit records both issuance and denials, chain verifies.
    let events = state.store.list_audit(200, None);
    assert!(events.iter().any(|e| e.action_kind == "step_up.issued"));
    assert!(events.iter().any(|e| e.action_kind == "step_up.denied"));
    assert_eq!(
        state.store.verify_audit_chain().unwrap(),
        state.store.audit_count()
    );

    // Bearer-authenticated step-up also works (user/session binding = token actor).
    let (status, _, text) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": other,
                "reason": "rotate token",
                "action": "file_delete",
                "server_id": "events",
                "resource": "plugins/old.jar",
                "revision": 4
            }),
            &[("authorization", &format!("Bearer {other}"))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={text}");
    let bearer_ticket: Value = serde_json::from_str(&text).unwrap();
    let bt = bearer_ticket["step_up_token"].as_str().unwrap();
    let bfp = step_up_fingerprint("file_delete", "events", Some("plugins/old.jar"), Some(4));
    assert!(
        state
            .store
            .consume_step_up_ticket(
                bt,
                "",
                &{
                    let mut p = other.split('_');
                    p.next();
                    p.next();
                    format!("token:{}", p.next().unwrap())
                },
                "file_delete",
                &bfp,
                Some(4),
            )
            .is_ok()
    );
    // Second consumption fails.
    assert!(
        state
            .store
            .consume_step_up_ticket(
                bt,
                "",
                &{
                    let mut p = other.split('_');
                    p.next();
                    p.next();
                    format!("token:{}", p.next().unwrap())
                },
                "file_delete",
                &bfp,
                Some(4),
            )
            .is_err()
    );
}

#[tokio::test]
async fn h2_stepup_rate_limit_and_validation() {
    let (_dir, state) = fixture_state("h2-stepup-limit");
    let app = router(state.clone());
    let admin = issued(&state, "admin", "network", "");
    for _ in 0..5 {
        let (status, _, _) = send(
            &app,
            post_req(
                "/api/v1/step-up",
                &json!({
                    "token": "sr_live_bad0000_0000",
                    "reason": "test",
                    "action": "config_apply",
                    "server_id": "smp-main"
                }),
                &[("authorization", &format!("Bearer {admin}"))],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, headers, text) = send(
        &app,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": admin,
                "reason": "test",
                "action": "config_apply",
                "server_id": "smp-main"
            }),
            &[("authorization", &format!("Bearer {admin}"))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body={text}");
    assert!(headers.get(RETRY_AFTER).is_some());

    // Missing reason is rejected (fresh state).
    let (_dir2, state2) = fixture_state("h2-stepup-reason");
    let app2 = router(state2.clone());
    let admin2 = issued(&state2, "admin", "network", "");
    let (status, _, text) = send(
        &app2,
        post_req(
            "/api/v1/step-up",
            &json!({
                "token": admin2,
                "reason": "   ",
                "action": "config_apply",
                "server_id": "smp-main"
            }),
            &[("authorization", &format!("Bearer {admin2}"))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={text}");
    assert!(text.contains("reason_required"), "{text}");
}

#[tokio::test]
async fn h2_cli_scoped_token_issue_list_revoke_and_audit() {
    let dir = TempDir::new("h2-cli");
    let data_dir = dir.0.display().to_string();
    let bin = env!("CARGO_BIN_EXE_sunrise-panel");

    let out = std::process::Command::new(bin)
        .args([
            "token",
            "issue",
            "--role",
            "admin",
            "--scope",
            "server:smp-main",
            "--ttl-hours",
            "2",
            "--name",
            "h2-cli",
            "--data-dir",
            &data_dir,
        ])
        .output()
        .expect("run token issue");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("role=admin"), "{stdout}");
    assert!(stdout.contains("scope=server:smp-main"), "{stdout}");
    let token = stdout
        .lines()
        .find_map(|l| l.strip_prefix("token (shown once): "))
        .expect("token line")
        .trim()
        .to_string();
    assert!(token.starts_with("sr_live_"), "{token}");
    assert_eq!(token.len(), "sr_live_".len() + 8 + 1 + 64);
    let prefix = token.split('_').nth(2).unwrap().to_string();

    let store = sunrise_panel::store::Store::open(&dir.0.join("panel.sqlite")).unwrap();
    let info = store.verify_scoped_token(&token).expect("stored hashed");
    assert_eq!(info.role, "admin");
    assert_eq!(info.scope_kind, "server");
    assert_eq!(info.scope_id, "smp-main");
    assert!(info.expires_at_ms.saturating_sub(info.created_at_ms) >= 2 * 3600 * 1000);
    assert_eq!(store.audit_count(), 1);

    // List shows metadata, never the raw secret.
    let out = std::process::Command::new(bin)
        .args(["token", "list", "--data-dir", &data_dir])
        .output()
        .expect("run token list");
    assert!(out.status.success());
    let list_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        list_stdout.contains(&format!("prefix={prefix}")),
        "{list_stdout}"
    );
    assert!(list_stdout.contains("role=admin"), "{list_stdout}");
    assert!(
        list_stdout.contains("scope=server:smp-main"),
        "{list_stdout}"
    );
    assert!(list_stdout.contains("revoked=false"), "{list_stdout}");
    assert!(!list_stdout.contains(&token), "raw token leaked in list");
    assert!(
        !list_stdout.contains(token.rsplit('_').next().unwrap()),
        "raw secret leaked in list"
    );

    // Revoke by positional id takes effect immediately and is audited.
    let out = std::process::Command::new(bin)
        .args(["token", "revoke", &prefix, "--data-dir", &data_dir])
        .output()
        .expect("run token revoke");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(store.verify_scoped_token(&token).is_none());
    let out = std::process::Command::new(bin)
        .args(["token", "list", "--data-dir", &data_dir])
        .output()
        .expect("run token list after revoke");
    let list_after = String::from_utf8_lossy(&out.stdout);
    assert!(list_after.contains("revoked=true"), "{list_after}");
    assert!(store.audit_count() >= 2);
    assert_eq!(store.verify_audit_chain().unwrap(), store.audit_count());
    let events = store.list_audit(50, None);
    assert!(events.iter().any(|e| e.action_kind == "token.issue"));
    assert!(events.iter().any(|e| e.action_kind == "token.revoke"));
}

#[tokio::test]
async fn h2_revoke_scoped_token_revokes_browser_sessions() {
    let (_dir, state) = fixture_state("h2-revoke-sessions");
    let (token, prefix) = state
        .store
        .issue_scoped_token("revoke-me", "admin", "network", "", 3600)
        .unwrap();
    let session = state
        .store
        .create_session(&format!("token:{prefix}"), "admin", "network", "", 3600)
        .unwrap();
    let other = state
        .store
        .create_session("token:other", "admin", "network", "", 3600)
        .unwrap();
    assert!(state.store.get_session(&session.session_id).is_some());
    assert!(state.store.revoke_scoped_token(&prefix));
    assert!(state.store.verify_scoped_token(&token).is_none());
    assert!(state.store.get_session(&session.session_id).is_none());
    assert!(state.store.get_session(&other.session_id).is_some());
}
