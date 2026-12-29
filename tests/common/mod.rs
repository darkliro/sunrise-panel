#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use sunrise_panel::config::Config;
use sunrise_panel::routes;
use sunrise_panel::state::AppState;
use tower::ServiceExt;

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sunrise-panel-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn test_config(dir: &TempDir, dev_mode: bool) -> Config {
    Config {
        data_dir: dir.0.display().to_string(),
        dev_mode,
        fixtures: true,
        tailscale_socket: dir.0.join("no-tailscaled.sock").display().to_string(),
        catalog_online: false,
        ..Default::default()
    }
}

pub fn fixture_state(tag: &str) -> (TempDir, Arc<AppState>) {
    let dir = TempDir::new(tag);
    let cfg = test_config(&dir, true);
    let state = AppState::new(cfg, "test-build").expect("state");
    (dir, state)
}

pub fn request(method: &str, uri: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

pub async fn send(
    app: &axum::Router,
    req: Request<Body>,
) -> (axum::http::StatusCode, axum::http::HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

pub async fn get_text(
    app: &axum::Router,
    uri: &str,
) -> (axum::http::StatusCode, axum::http::HeaderMap, String) {
    send(app, request("GET", uri)).await
}

pub fn router(state: Arc<AppState>) -> axum::Router {
    routes::app(state)
}
