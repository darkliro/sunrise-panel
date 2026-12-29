use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bind: String,
    pub data_dir: String,
    pub dev_mode: bool,
    pub fixtures: bool,
    pub tailscale_socket: String,
    pub public_origin: String,
    pub tls_terminated: bool,
    pub external_link_hosts: Vec<String>,
    pub alert_discord_webhook: Option<String>,
    pub alert_ntfy_url: Option<String>,
    pub crash_dir: Option<String>,
    pub insecure_bind: bool,
    pub server_data_root: Option<String>,
    pub config_root: Option<String>,
    pub plugin_catalog_path: Option<String>,
    pub resourcepack_external_fetch: bool,
    pub resourcepack_external_hosts: Vec<String>,
    pub catalog_online: bool,
    pub server_binaries: BTreeMap<String, String>,
    pub server_binary_allowlist: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".into(),
            data_dir: "data".into(),
            dev_mode: false,
            fixtures: false,
            tailscale_socket: "/var/run/tailscale/tailscaled.sock".into(),
            public_origin: "http://127.0.0.1:8787".into(),
            tls_terminated: false,
            external_link_hosts: vec!["github.com".into()],
            alert_discord_webhook: None,
            alert_ntfy_url: None,
            crash_dir: None,
            insecure_bind: false,
            server_data_root: None,
            config_root: None,
            plugin_catalog_path: None,
            resourcepack_external_fetch: false,
            resourcepack_external_hosts: Vec::new(),
            catalog_online: true,
            server_binaries: BTreeMap::new(),
            server_binary_allowlist: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
        toml::from_str(&raw).map_err(|e| format!("parse config {path}: {e}"))
    }
}

/// Refuse public plaintext binds unless explicitly acknowledged; loopback and
/// Tailscale CGNAT addresses are the only default-safe listeners.
pub fn validate_bind(bind: &str, insecure_bind: bool) -> Result<std::net::SocketAddr, String> {
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|e| format!("invalid bind {bind}: {e}"))?;
    let ip = addr.ip();
    let loopback = ip.is_loopback();
    let tailnet = matches!(ip, std::net::IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64);
    if !loopback && !tailnet && !insecure_bind {
        return Err(format!(
            "refusing public/unspecified bind {addr}; bind loopback/tailnet, terminate TLS via Tailscale Serve, or pass --insecure-bind for local development"
        ));
    }
    Ok(addr)
}
