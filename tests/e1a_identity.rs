mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use common::{TempDir, fixture_state, get_text, request, router, send, test_config};
use sunrise_panel::config::Config;
use sunrise_panel::identity::{AuthContext, resolve_identity, whois_localapi};
use sunrise_panel::state::AppState;
use sunrise_panel::store::Store;

#[test]
fn e1a_whois_json_parsing() {
    let body = br#"{"Node":{"Name":"pc-fixe"},"UserProfile":{"ID":7,"LoginName":"owner@example.ts.net","DisplayName":"Owner"}}"#;
    let user = sunrise_panel::identity::parse_whois_json(body).expect("user");
    assert_eq!(user.login, "owner@example.ts.net");
    assert_eq!(user.display_name, "Owner");
    assert!(sunrise_panel::identity::parse_whois_json(b"{}").is_none());
    assert!(sunrise_panel::identity::parse_whois_json(b"not json").is_none());
    assert!(
        sunrise_panel::identity::parse_whois_json(br#"{"UserProfile":{"LoginName":""}}"#).is_none()
    );
    // LocalAPI format used by tailscaled older versions.
    let legacy = br#"{"User":{"LoginName":"admin@example.ts.net"}}"#;
    let user = sunrise_panel::identity::parse_whois_json(legacy).expect("legacy user");
    assert_eq!(user.display_name, "admin@example.ts.net");
}

#[test]
fn e1a_token_issuance_hashed_at_rest_and_read_only() {
    let dir = TempDir::new("tokens");
    let store = Store::open(&dir.0.join("panel.sqlite")).unwrap();
    let (token, prefix) = store.issue_readonly_token("viewer-ci").unwrap();
    assert!(token.starts_with(&format!("sr_ro_{prefix}_")));
    assert_eq!(token.len(), "sr_ro_".len() + 8 + 1 + 64);
    let info = store.verify_token(&token).expect("valid token");
    assert!(info.read_only);
    assert_eq!(info.name, "viewer-ci");
    assert_eq!(info.prefix, prefix);
    assert!(store.verify_token("sr_ro_00000000_deadbeef").is_none());
    assert!(store.verify_token(&format!("{token}x")).is_none());

    // Token plaintext must not be present in SQLite/WAL bytes.
    drop(store);
    for entry in std::fs::read_dir(&dir.0).unwrap().flatten() {
        let bytes = std::fs::read(entry.path()).unwrap_or_default();
        let needle = token.as_bytes();
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext token leaked to {}",
            entry.path().display()
        );
    }
    let store = Store::open(&dir.0.join("panel.sqlite")).unwrap();
    assert!(store.revoke_token(&prefix));
    assert!(store.verify_token(&token).is_none());
    assert!(store.list_tokens().is_empty());
}

#[tokio::test]
async fn e1a_tailscale_whois_only_never_client_header() {
    let dir = TempDir::new("whois");
    // No tailscaled socket: spoofed client identity headers must not authenticate.
    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        dev_mode: false,
        fixtures: true,
        tailscale_socket: dir.0.join("missing.sock").display().to_string(),
        ..Default::default()
    };
    let state = AppState::new(cfg, "test").unwrap();
    let app = router(state);
    let mut req = request("GET", "/");
    req.headers_mut().insert(
        "tailscale-user-login",
        HeaderValue::from_static("attacker@example.ts.net"),
    );
    req.headers_mut()
        .insert("tailscale-user-name", HeaderValue::from_static("Attacker"));
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!body.contains("Attacker"));

    // Spoofed headers do not even reach the API.
    let mut req = request("GET", "/api/v1/flight");
    req.headers_mut().insert(
        "tailscale-user-login",
        HeaderValue::from_static("attacker@example.ts.net"),
    );
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn e1a_bearer_readonly_token_authenticates() {
    let dir = TempDir::new("bearer");
    let store = Store::open(&dir.0.join("panel.sqlite")).unwrap();
    let (token, _) = store.issue_readonly_token("viewer").unwrap();
    drop(store);
    let cfg = test_config(&dir, false);
    let state = AppState::new(cfg, "test").unwrap();
    let app = router(state);

    let (status, _, _) = get_text(&app, "/").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let mut req = request("GET", "/");
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("token:viewer"));
    assert!(body.contains("bearer-token"));
    assert!(body.contains("Role: Viewer"));
    assert!(body.contains("Scope: network"));
    assert!(!body.contains("E1a"));

    let mut req = request("GET", "/api/v1/flight");
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer sr_ro_bad_bad"),
    );
    let (status, _, _) = send(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

async fn spawn_fake_localapi(
    socket: &std::path::Path,
    response_body: &'static str,
    hits: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::UnixListener::bind(socket).expect("bind fake localapi");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            hits.fetch_add(1, Ordering::SeqCst);
            let body = response_body.as_bytes();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                response_body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    })
}

#[tokio::test]
async fn e1a_tailscale_localapi_whois_resolves_identity() {
    let dir = TempDir::new("localapi");
    let socket = dir.0.join("tailscaled.sock");
    let hits = Arc::new(AtomicUsize::new(0));
    let handle = spawn_fake_localapi(
        &socket,
        r#"{"Node":{"Name":"pc-fixe"},"UserProfile":{"ID":7,"LoginName":"owner@example.ts.net","DisplayName":"Owner"}}"#,
        hits.clone(),
    )
    .await;
    // Direct resolver call exercises the real Unix-socket HTTP client.
    let user = whois_localapi(
        &socket.display().to_string(),
        std::net::IpAddr::from([100, 64, 0, 5]),
    )
    .await
    .expect("lookup")
    .expect("user");
    assert_eq!(user.login, "owner@example.ts.net");
    assert!(hits.load(Ordering::SeqCst) >= 1);

    let cfg = Config {
        data_dir: dir.0.display().to_string(),
        dev_mode: false,
        fixtures: true,
        tailscale_socket: socket.display().to_string(),
        ..Default::default()
    };
    let state = AppState::new(cfg, "test").unwrap();
    let app = router(state);
    let mut req = request("GET", "/");
    req.headers_mut().insert(
        "tailscale-user-login",
        HeaderValue::from_static("evil@example.ts.net"),
    );
    let (status, _, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Owner"));
    assert!(body.contains("tailscale-whois"));
    assert!(!body.contains("evil@example.ts.net"));
    handle.abort();

    // A known tailnet socket that returns no UserProfile denies access.
    let socket2 = dir.0.join("tailscaled-empty.sock");
    let handle2 = spawn_fake_localapi(
        &socket2,
        r#"{"Node":{"Name":"pc-fixe"}}"#,
        Arc::new(AtomicUsize::new(0)),
    )
    .await;
    let cfg2 = Config {
        data_dir: dir.0.join("data2").display().to_string(),
        dev_mode: false,
        fixtures: true,
        tailscale_socket: socket2.display().to_string(),
        ..Default::default()
    };
    let state2 = AppState::new(cfg2, "test").unwrap();
    let app2 = router(state2);
    let mut req = request("GET", "/");
    req.headers_mut().insert(
        "tailscale-user-login",
        HeaderValue::from_static("evil@example.ts.net"),
    );
    let (status, _, _) = send(&app2, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    handle2.abort();
}

#[tokio::test]
async fn e1a_auth_context_requires_readonly_token() {
    let dir = TempDir::new("ctx");
    let store = Store::open(&dir.0.join("panel.sqlite")).unwrap();
    let (token, _) = store.issue_readonly_token("ci").unwrap();
    let ctx = AuthContext {
        store: &store,
        dev_mode: false,
        tailscale_socket: &dir.0.join("none.sock").display().to_string(),
    };
    let id = resolve_identity(
        &ctx,
        std::net::IpAddr::from([127, 0, 0, 1]),
        Some(&format!("Bearer {token}")),
    )
    .await
    .unwrap();
    assert!(id.login.len() == 8);
    let fail = resolve_identity(
        &ctx,
        std::net::IpAddr::from([127, 0, 0, 1]),
        Some("Bearer nope"),
    )
    .await;
    assert!(fail.is_err());
    let _ = fixture_state("unused");
}
