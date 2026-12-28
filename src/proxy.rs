//! Typed proxy control-room model. State lives in panel SQLite; proxy config files are never written.

use serde::{Deserialize, Serialize};

use crate::wire::clean_text;

pub const MAX_PROXY_BACKENDS: usize = 64;
pub const MAX_FORCED_HOSTS: usize = 64;
pub const MAX_MOTD_BYTES: usize = 512;
pub const MAX_MAINTENANCE_BYTES: usize = 256;
pub const MAX_DRAIN_COUNTDOWN_SECS: u16 = 300;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyBackend {
    pub backend_id: String,
    #[serde(default)]
    pub server_id: Option<String>,
    pub address: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub weight: u32,
    #[serde(default)]
    pub draining: bool,
    #[serde(default)]
    pub drain_countdown_secs: u16,
    #[serde(default)]
    pub drain_started_ms: Option<u64>,
    #[serde(default)]
    pub online_players: u32,
    #[serde(default = "default_true")]
    pub healthy: bool,
    #[serde(default)]
    pub status: String,
}

fn default_true() -> bool {
    true
}

impl ProxyBackend {
    pub fn drain_remaining_secs(&self, now_ms: u64) -> Option<u64> {
        if !self.draining {
            return None;
        }
        let Some(started) = self.drain_started_ms else {
            return Some(self.drain_countdown_secs as u64);
        };
        let elapsed = now_ms.saturating_sub(started) / 1000;
        Some((self.drain_countdown_secs as u64).saturating_sub(elapsed))
    }

    pub fn refresh_status(&mut self, now_ms: u64) {
        if self.draining {
            let remaining = self.drain_remaining_secs(now_ms).unwrap_or(0);
            self.status = if remaining == 0 {
                "drained".into()
            } else {
                format!("draining ({remaining}s)")
            };
        } else {
            self.status = if self.healthy {
                "online".into()
            } else {
                "offline".into()
            };
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcedHost {
    pub host: String,
    pub backend_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyState {
    pub proxy_id: String,
    pub provider: String,
    #[serde(default)]
    pub node_id: Option<String>,
    pub revision: u64,
    pub backends: Vec<ProxyBackend>,
    pub forced_hosts: Vec<ForcedHost>,
    pub motd: String,
    pub player_cap: u32,
    pub maintenance: bool,
    pub maintenance_message: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyView {
    #[serde(flatten)]
    pub state: ProxyState,
    pub stale: bool,
    pub actions_disabled: bool,
    pub stale_reason: Option<String>,
}

pub fn fixture_proxy(now_ms: u64) -> ProxyState {
    ProxyState {
        proxy_id: "proxy-main".into(),
        provider: "velocity".into(),
        node_id: Some("pc-fixe".into()),
        revision: 1,
        backends: vec![
            ProxyBackend {
                backend_id: "smp-main".into(),
                server_id: Some("smp-main".into()),
                address: "10.64.0.11:25565".into(),
                node_id: Some("pc-fixe".into()),
                weight: 1,
                draining: false,
                drain_countdown_secs: 0,
                drain_started_ms: None,
                online_players: 2,
                healthy: true,
                status: "online".into(),
            },
            ProxyBackend {
                backend_id: "events".into(),
                server_id: Some("events".into()),
                address: "10.64.0.21:25565".into(),
                node_id: Some("node-eu-1".into()),
                weight: 1,
                draining: false,
                drain_countdown_secs: 0,
                drain_started_ms: None,
                online_players: 0,
                healthy: true,
                status: "online".into(),
            },
            ProxyBackend {
                backend_id: "creative".into(),
                server_id: Some("creative".into()),
                address: "10.64.0.33:25565".into(),
                node_id: Some("node-awaiting".into()),
                weight: 1,
                draining: false,
                drain_countdown_secs: 0,
                drain_started_ms: None,
                online_players: 0,
                healthy: false,
                status: "offline".into(),
            },
        ],
        forced_hosts: vec![ForcedHost {
            host: "events.example.ts.net".into(),
            backend_id: "events".into(),
        }],
        motd: "Sunrise Network · be kind".into(),
        player_cap: 200,
        maintenance: false,
        maintenance_message: "Server is under maintenance".into(),
        updated_at_ms: now_ms,
    }
}

pub fn valid_backend_id(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() <= 48
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

pub fn valid_address(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 255
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        && s.contains(':')
}

pub fn validate_text(s: &str, max_bytes: usize) -> Result<String, String> {
    if s.len() > max_bytes {
        return Err(format!("text exceeds {max_bytes} bytes"));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err("control characters are not allowed".into());
    }
    Ok(clean_text(s, max_bytes))
}

pub fn valid_forced_host(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 253
        && !s.contains(['/', '\\', ' ', '\t'])
        && !s.chars().any(|c| c.is_control())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*'))
}
