//! E1b principal resolution: scoped API tokens, sessions, CSRF/Origin checks.

use std::collections::HashMap;
use std::net::IpAddr;

use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN};

use crate::config::Config;
use crate::identity::{AuthContext, AuthFailure, Identity, IdentitySource, resolve_identity};
use crate::rbac::{Grant, Role, Scope};
use crate::store::{Store, constant_time_eq};

pub const SESSION_COOKIE: &str = "__Host-sunrise_session";
pub const SESSION_COOKIE_HTTP: &str = "sunrise_session";
pub const CSRF_HEADER: &str = "x-sunrise-csrf";

pub const LOGIN_MAX_FAILURES: u32 = 5;
pub const LOGIN_WINDOW_MS: u64 = 60_000;
pub const LOGIN_BACKOFF_BASE_MS: u64 = 1_000;
pub const LOGIN_BACKOFF_MAX_MS: u64 = 300_000;
pub const STEP_UP_MAX_FAILURES: u32 = 5;
pub const STEP_UP_WINDOW_MS: u64 = 60_000;
pub const STEP_UP_BACKOFF_BASE_MS: u64 = 1_000;
pub const STEP_UP_BACKOFF_MAX_MS: u64 = 300_000;

pub fn cookie_secure(cfg: &Config) -> bool {
    cfg.tls_terminated || cfg.public_origin.starts_with("https://")
}

pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        SESSION_COOKIE
    } else {
        SESSION_COOKIE_HTTP
    }
}

pub fn session_cookie_header(session_id: &str, max_age_secs: u64, secure: bool) -> String {
    let mut value = format!(
        "{}={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}",
        session_cookie_name(secure)
    );
    if secure {
        value.push_str("; Secure");
    }
    value
}

pub fn clear_session_cookie_header(secure: bool) -> String {
    let mut value = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        session_cookie_name(secure)
    );
    if secure {
        value.push_str("; Secure");
    }
    value
}

#[derive(Debug, Clone, Default)]
struct LimitEntry {
    failures: u32,
    last_failure_ms: u64,
    blocked_until_ms: u64,
}

#[derive(Debug, Default)]
pub struct FailureLimiter {
    entries: HashMap<String, LimitEntry>,
}

impl FailureLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_limited(&mut self, key: &str, now_ms: u64) -> Option<u64> {
        let entry = self.entries.get(key)?;
        if now_ms < entry.blocked_until_ms {
            let remaining = entry.blocked_until_ms - now_ms;
            return Some(remaining.div_ceil(1000).max(1));
        }
        None
    }

    pub fn record_failure(
        &mut self,
        key: &str,
        now_ms: u64,
        max_failures: u32,
        window_ms: u64,
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    ) {
        self.entries.retain(|_, e| {
            now_ms.saturating_sub(e.last_failure_ms) < max_backoff_ms.max(window_ms)
        });
        let entry = self.entries.entry(key.to_string()).or_default();
        if now_ms.saturating_sub(entry.last_failure_ms) > window_ms {
            entry.failures = 0;
        }
        entry.last_failure_ms = now_ms;
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= max_failures {
            let over = entry.failures - max_failures;
            let exponent = over.min(16);
            let backoff = base_backoff_ms
                .saturating_mul(1u64 << exponent)
                .min(max_backoff_ms);
            entry.blocked_until_ms = now_ms.saturating_add(backoff);
        }
    }

    pub fn record_success(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    Bearer,
    Session {
        session_id: String,
        csrf_token: String,
    },
    DevLoopback,
    Tailscale,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub actor_id: String,
    pub display_name: String,
    pub grants: Vec<Grant>,
    pub method: AuthMethod,
    pub read_only: bool,
}

impl Principal {
    pub fn step_up_session_id(&self) -> &str {
        match &self.method {
            AuthMethod::Session { session_id, .. } => session_id.as_str(),
            _ => "",
        }
    }

    pub fn csrf_token(&self) -> Option<&str> {
        match &self.method {
            AuthMethod::Session { csrf_token, .. } => Some(csrf_token.as_str()),
            _ => None,
        }
    }
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

pub async fn resolve_principal(
    store: &Store,
    cfg: &Config,
    peer: IpAddr,
    headers: &HeaderMap,
) -> Result<(Identity, Principal), AuthFailure> {
    let auth_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if let Some(auth) = auth_header.as_deref() {
        let token = auth
            .strip_prefix("Bearer ")
            .ok_or(AuthFailure::InvalidToken)?
            .trim();
        if token.starts_with("sr_live_") {
            let info = store
                .verify_scoped_token(token)
                .ok_or(AuthFailure::InvalidToken)?;
            let role = Role::parse(&info.role).ok_or(AuthFailure::InvalidToken)?;
            let scope = Scope::from_parts(&info.scope_kind, &info.scope_id)
                .ok_or(AuthFailure::InvalidToken)?;
            let identity = Identity {
                login: info.prefix.clone(),
                display_name: format!("token:{}", info.name),
                source: IdentitySource::Token,
            };
            let principal = Principal {
                actor_id: format!("token:{}", info.prefix),
                display_name: identity.display_name.clone(),
                grants: vec![Grant { role, scope }],
                method: AuthMethod::Bearer,
                read_only: false,
            };
            return Ok((identity, principal));
        }
        let ctx = AuthContext {
            store,
            dev_mode: false,
            tailscale_socket: &cfg.tailscale_socket,
        };
        // Read-only bearer tokens go through the legacy resolver.
        let identity = resolve_identity(&ctx, peer, Some(auth)).await?;
        let principal = Principal {
            actor_id: format!("token:{}", identity.login),
            display_name: identity.display_name.clone(),
            grants: vec![Grant {
                role: Role::Viewer,
                scope: Scope::Network,
            }],
            method: AuthMethod::Bearer,
            read_only: true,
        };
        return Ok((identity, principal));
    }

    if let Some(session_token) = cookie_value(headers, session_cookie_name(cookie_secure(cfg))) {
        let session = store
            .get_session(&session_token)
            .ok_or(AuthFailure::InvalidToken)?;
        let role = Role::parse(&session.role).ok_or(AuthFailure::InvalidToken)?;
        let scope = Scope::from_parts(&session.scope_kind, &session.scope_id)
            .ok_or(AuthFailure::InvalidToken)?;
        let identity = Identity {
            login: session.actor_id.clone(),
            display_name: session.actor_id.clone(),
            source: IdentitySource::Token,
        };
        let principal = Principal {
            actor_id: session.actor_id.clone(),
            display_name: session.actor_id.clone(),
            grants: vec![Grant { role, scope }],
            method: AuthMethod::Session {
                session_id: session.session_id.clone(),
                csrf_token: session.csrf_token.clone(),
            },
            read_only: false,
        };
        return Ok((identity, principal));
    }

    let ctx = AuthContext {
        store,
        dev_mode: cfg.dev_mode,
        tailscale_socket: &cfg.tailscale_socket,
    };
    let identity = resolve_identity(&ctx, peer, None).await?;
    let (method, read_only) = match identity.source {
        IdentitySource::DevLoopback => (AuthMethod::DevLoopback, true),
        IdentitySource::Tailscale => (AuthMethod::Tailscale, true),
        IdentitySource::Token => (AuthMethod::Bearer, true),
    };
    let principal = Principal {
        actor_id: identity.login.clone(),
        display_name: identity.display_name.clone(),
        grants: vec![Grant {
            role: Role::Viewer,
            scope: Scope::Network,
        }],
        method,
        read_only,
    };
    Ok((identity, principal))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfError {
    OriginRejected,
    CsrfFailed,
}

impl CsrfError {
    pub fn code(self) -> &'static str {
        match self {
            Self::OriginRejected => "origin_rejected",
            Self::CsrfFailed => "csrf_failed",
        }
    }
}

fn normalize_origin(s: &str) -> &str {
    s.trim().trim_end_matches('/')
}

pub fn validate_csrf_origin(
    principal: &Principal,
    headers: &HeaderMap,
    query: Option<&str>,
    public_origin: &str,
) -> Result<(), CsrfError> {
    if let Some(q) = query {
        for pair in q.split('&') {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            if key.contains("csrf") {
                return Err(CsrfError::CsrfFailed);
            }
        }
    }
    let origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(normalize_origin);
    let expected = normalize_origin(public_origin);
    let fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());

    match &principal.method {
        AuthMethod::Session { csrf_token, .. } => {
            let Some(origin) = origin else {
                return Err(CsrfError::OriginRejected);
            };
            if origin != expected {
                return Err(CsrfError::OriginRejected);
            }
            if fetch_site.as_deref().is_some_and(|s| s != "same-origin") {
                return Err(CsrfError::OriginRejected);
            }
            let provided = headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if provided.is_empty() || !constant_time_eq(provided.as_bytes(), csrf_token.as_bytes())
            {
                return Err(CsrfError::CsrfFailed);
            }
            Ok(())
        }
        AuthMethod::Bearer => {
            if let Some(origin) = origin
                && origin != expected
            {
                return Err(CsrfError::OriginRejected);
            }
            if fetch_site.as_deref().is_some_and(|s| s != "same-origin") {
                return Err(CsrfError::OriginRejected);
            }
            Ok(())
        }
        AuthMethod::DevLoopback | AuthMethod::Tailscale => {
            if let Some(origin) = origin
                && origin != expected
            {
                return Err(CsrfError::OriginRejected);
            }
            if fetch_site.as_deref().is_some_and(|s| s != "same-origin") {
                return Err(CsrfError::OriginRejected);
            }
            Ok(())
        }
    }
}
