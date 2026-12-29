//! Read-only identity extraction: scoped bearer tokens, loopback dev mode, and
//! Tailscale LocalAPI WhoIs. Client-supplied Tailscale-User-* headers are never trusted.

use std::net::IpAddr;
#[cfg(unix)]
use std::time::Duration;

use serde_json::Value;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::store::Store;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySource {
    Tailscale,
    Token,
    DevLoopback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub login: String,
    pub display_name: String,
    pub source: IdentitySource,
}

impl Identity {
    pub fn source_label(&self) -> &'static str {
        match self.source {
            IdentitySource::Tailscale => "tailscale-whois",
            IdentitySource::Token => "bearer-token",
            IdentitySource::DevLoopback => "dev-loopback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleUser {
    pub login: String,
    pub display_name: String,
}

/// Parse the LocalAPI `/localapi/v0/whois` payload. Missing user profile means
/// the source address is not a known tailnet peer.
pub fn parse_whois_json(body: &[u8]) -> Option<TailscaleUser> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let profile = v.get("UserProfile").filter(|p| p.is_object());
    let login = profile
        .and_then(|p| p.get("LoginName"))
        .and_then(Value::as_str)
        .or_else(|| {
            v.get("User")
                .and_then(|u| u.get("LoginName"))
                .and_then(Value::as_str)
        })?;
    let login = login.trim();
    if login.is_empty() || login.len() > 256 || login.chars().any(|c| c.is_control()) {
        return None;
    }
    let display = profile
        .and_then(|p| p.get("DisplayName"))
        .and_then(Value::as_str)
        .unwrap_or(login)
        .trim();
    let display_name = if display.is_empty() {
        login.to_string()
    } else {
        display.to_string()
    };
    Some(TailscaleUser {
        login: login.to_string(),
        display_name,
    })
}

#[cfg(unix)]
fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Query the local tailscaled LocalAPI over its Unix socket. Never shells out.
#[cfg(unix)]
pub async fn whois_localapi(socket: &str, ip: IpAddr) -> Result<Option<TailscaleUser>, String> {
    let mut stream = tokio::time::timeout(Duration::from_millis(1200), UnixStream::connect(socket))
        .await
        .map_err(|_| "tailscale socket timeout".to_string())?
        .map_err(|e| format!("tailscale socket unavailable: {e}"))?;
    let addr = percent_encode(&ip.to_string());
    let req = format!(
        "GET /localapi/v0/whois?addr={addr} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("tailscale write: {e}"))?;
    let mut buf = Vec::with_capacity(4096);
    let read = tokio::time::timeout(Duration::from_millis(1200), stream.read_to_end(&mut buf));
    let _ = read.await;
    if buf.len() > 64 * 1024 {
        return Err("tailscale response too large".into());
    }
    let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("tailscale response malformed".into());
    };
    let head = String::from_utf8_lossy(&buf[..split]);
    let status = head.lines().next().unwrap_or("");
    if status.contains(" 404 ") || status.contains(" 403 ") {
        return Ok(None);
    }
    if !status.contains(" 200 ") {
        return Err(format!("tailscale whois status: {status}"));
    }
    let body = &buf[split + 4..];
    Ok(parse_whois_json(body))
}

#[cfg(not(unix))]
pub async fn whois_localapi(_socket: &str, _ip: IpAddr) -> Result<Option<TailscaleUser>, String> {
    Err("Tailscale LocalAPI Unix socket is unavailable on this platform".into())
}

pub fn parse_tailscale_status_ip(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let ips = v.get("Self")?.get("TailscaleIPs")?.as_array()?;
    for ip in ips {
        let Some(text) = ip.as_str() else { continue };
        let Ok(addr) = text.parse::<std::net::IpAddr>() else {
            continue;
        };
        if let std::net::IpAddr::V4(v4) = addr
            && v4.octets()[0] == 100
        {
            return Some(v4.to_string());
        }
    }
    None
}

#[cfg(unix)]
pub async fn local_tailscale_ip(socket: &str) -> Option<String> {
    let mut stream = tokio::time::timeout(Duration::from_millis(600), UnixStream::connect(socket))
        .await
        .ok()?
        .ok()?;
    let req = "GET /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::with_capacity(4096);
    let _ = tokio::time::timeout(Duration::from_millis(800), stream.read_to_end(&mut buf)).await;
    if buf.len() > 1024 * 1024 {
        return None;
    }
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..split]);
    if !head.lines().next().unwrap_or("").contains(" 200 ") {
        return None;
    }
    parse_tailscale_status_ip(&buf[split + 4..])
}

#[cfg(not(unix))]
pub async fn local_tailscale_ip(_socket: &str) -> Option<String> {
    None
}

pub struct AuthContext<'a> {
    pub store: &'a Store,
    pub dev_mode: bool,
    pub tailscale_socket: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    Missing,
    InvalidToken,
    UnknownPeer(String),
}

impl AuthFailure {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "unauthorized",
            Self::InvalidToken => "invalid_token",
            Self::UnknownPeer(_) => "whois_denied",
        }
    }
}

pub async fn resolve_identity(
    ctx: &AuthContext<'_>,
    peer: IpAddr,
    authorization: Option<&str>,
) -> Result<Identity, AuthFailure> {
    if let Some(auth) = authorization {
        let token = auth
            .strip_prefix("Bearer ")
            .ok_or(AuthFailure::InvalidToken)?
            .trim();
        return match ctx.store.verify_token(token) {
            Some(info) if info.read_only => Ok(Identity {
                login: info.prefix.clone(),
                display_name: format!("token:{}", info.name),
                source: IdentitySource::Token,
            }),
            _ => Err(AuthFailure::InvalidToken),
        };
    }
    if ctx.dev_mode && peer.is_loopback() {
        return Ok(Identity {
            login: "dev-loopback".into(),
            display_name: "Local development (read-only)".into(),
            source: IdentitySource::DevLoopback,
        });
    }
    match whois_localapi(ctx.tailscale_socket, peer).await {
        Ok(Some(user)) => Ok(Identity {
            login: user.login,
            display_name: user.display_name,
            source: IdentitySource::Tailscale,
        }),
        Ok(None) => Err(AuthFailure::UnknownPeer(
            "peer not present in tailnet WhoIs".into(),
        )),
        Err(e) => Err(AuthFailure::UnknownPeer(e)),
    }
}
