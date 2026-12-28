//! E1b principal resolution: scoped API tokens, sessions, CSRF/Origin checks.

use std::net::IpAddr;

use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN};

use crate::config::Config;
use crate::identity::{AuthContext, AuthFailure, Identity, IdentitySource, resolve_identity};
use crate::rbac::{Grant, Role, Scope};
use crate::store::{Store, constant_time_eq};

pub const SESSION_COOKIE: &str = "__Host-sunrise_session";
pub const CSRF_HEADER: &str = "x-sunrise-csrf";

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

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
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

    if let Some(session_token) = cookie_value(headers, SESSION_COOKIE) {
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
            Ok(())
        }
    }
}
