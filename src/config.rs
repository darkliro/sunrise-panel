use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub id: String,
    pub name: String,
    pub dir: String,
    #[serde(default)]
    pub binary: Option<String>,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub api_token_file: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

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
    pub stop_timeout_secs: u64,
    pub servers: Vec<ServerConfig>,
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
            stop_timeout_secs: 120,
            servers: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|e| format!("parse config {path}: {e}"))?;
        cfg.resolve_for_config_path(path);
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn resolve_for_config_path(&mut self, path: &str) {
        let parent = Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let base = std::fs::canonicalize(parent).unwrap_or_else(|_| {
            std::env::current_dir()
                .map(|cwd| cwd.join(parent))
                .unwrap_or_else(|_| parent.to_path_buf())
        });
        self.resolve_paths(&base);
    }

    fn resolve_paths(&mut self, base: &Path) {
        let resolve = |raw: &str| resolve_relative(base, raw);
        self.data_dir = resolve(&self.data_dir);
        if let Some(v) = self.crash_dir.take() {
            self.crash_dir = Some(resolve(&v));
        }
        if let Some(v) = self.server_data_root.take() {
            self.server_data_root = Some(resolve(&v));
        }
        if let Some(v) = self.config_root.take() {
            self.config_root = Some(resolve(&v));
        }
        if let Some(v) = self.plugin_catalog_path.take() {
            self.plugin_catalog_path = Some(resolve(&v));
        }
        for v in self.server_binaries.values_mut() {
            *v = resolve(v);
        }
        for v in self.server_binary_allowlist.iter_mut() {
            *v = resolve(v);
        }
        for server in &mut self.servers {
            server.dir = resolve(&server.dir);
            if let Some(v) = server.binary.take() {
                server.binary = Some(resolve(&v));
            }
            if let Some(v) = server.api_token_file.take() {
                server.api_token_file = Some(resolve(&v));
            }
        }
    }

    pub fn server_data_root_path(&self) -> PathBuf {
        self.server_data_root
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(&self.data_dir).join("server"))
    }

    pub fn config_root_path(&self) -> PathBuf {
        self.config_root
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| self.server_data_root_path().join("config"))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.stop_timeout_secs == 0 || self.stop_timeout_secs > 24 * 3600 {
            return Err("stop_timeout_secs must be between 1 and 86400".into());
        }
        self.validate_servers()
    }

    pub fn validate_servers(&self) -> Result<(), String> {
        if self.servers.is_empty() {
            return Ok(());
        }
        let roots = self.allowed_roots()?;
        let mut seen = HashSet::new();
        for server in &self.servers {
            validate_server_id(&server.id)?;
            if !seen.insert(server.id.as_str()) {
                return Err(format!("duplicate [[servers]] id {:?}", server.id));
            }
            let name = server.name.trim();
            if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                return Err(format!(
                    "server {:?} has an invalid name (1..=128 printable characters)",
                    server.id
                ));
            }
            if server.port == Some(0) {
                return Err(format!("server {:?} port must be 1..=65535", server.id));
            }
            validate_dir_within(&server.dir, &roots)
                .map_err(|e| format!("server {:?} dir: {e}", server.id))?;
            if let Some(binary) = &server.binary {
                validate_binary_within(binary, &roots)
                    .map_err(|e| format!("server {:?} binary: {e}", server.id))?;
            }
            if let Some(url) = &server.api_url {
                parse_loopback_api_url(url)
                    .map_err(|e| format!("server {:?} api_url: {e}", server.id))?;
            }
            if let Some(token_file) = &server.api_token_file {
                validate_token_file(token_file)
                    .map_err(|e| format!("server {:?} api_token_file: {e}", server.id))?;
            }
        }
        Ok(())
    }

    fn allowed_roots(&self) -> Result<Vec<PathBuf>, String> {
        let mut roots = Vec::new();
        for raw in [
            Some(self.data_dir.as_str()),
            self.server_data_root.as_deref(),
            self.config_root.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        {
            roots.push(canonical_existing(Path::new(raw))?);
        }
        roots.push(canonical_existing(&self.server_data_root_path())?);
        roots.push(canonical_existing(&self.config_root_path())?);
        for raw in &self.server_binary_allowlist {
            if raw.trim().is_empty() {
                continue;
            }
            roots.push(canonical_existing(Path::new(raw))?);
        }
        Ok(roots)
    }
}

pub fn validate_server_id(id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !ok {
        return Err(format!(
            "invalid server id {id:?}: use 1..=64 characters of [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

fn resolve_relative(base: &Path, raw: &str) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        raw.to_string()
    } else {
        base.join(p).to_string_lossy().into_owned()
    }
}

fn canonical_existing(path: &Path) -> Result<PathBuf, String> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Ok(canon);
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("current_dir: {e}"))?
            .join(path)
    };
    Ok(normalize_lexically(&joined))
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn reject_symlink_components(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() || is_reparse(&md) {
                    return Err(format!(
                        "refusing symlink/reparse path component: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("stat path component: {e}")),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(md: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_md: &std::fs::Metadata) -> bool {
    false
}

fn path_is_within_root(canonical: &Path, root: &Path) -> bool {
    if canonical == root {
        return true;
    }
    match (std::fs::metadata(root).map(|m| m.is_dir()), root.is_dir()) {
        (Ok(true), _) | (_, true) => canonical.starts_with(root),
        _ => false,
    }
}

pub fn validate_dir_within(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.len() > 1024 || raw.contains('\0') {
        return Err("invalid directory path".into());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("directory path must be absolute".into());
    }
    reject_symlink_components(path)?;
    let md =
        std::fs::symlink_metadata(path).map_err(|e| format!("directory not accessible: {e}"))?;
    if md.file_type().is_symlink() || is_reparse(&md) {
        return Err("refusing symlink/reparse server directory".into());
    }
    if !md.is_dir() {
        return Err("server dir must be a directory".into());
    }
    let canonical =
        std::fs::canonicalize(path).map_err(|e| format!("canonicalize directory: {e}"))?;
    if !roots
        .iter()
        .any(|root| path_is_within_root(&canonical, root))
    {
        return Err(
            "directory is outside configured server_data_root/config_root/allowlist roots".into(),
        );
    }
    Ok(canonical)
}

pub fn validate_binary_within(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.len() > 1024 || raw.contains('\0') {
        return Err("invalid binary path".into());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("binary path must be absolute in trusted config".into());
    }
    reject_symlink_components(path)?;
    let md = std::fs::symlink_metadata(path).map_err(|e| format!("binary not accessible: {e}"))?;
    if md.file_type().is_symlink() || is_reparse(&md) {
        return Err("refusing symlink/reparse point as server binary".into());
    }
    if !md.is_file() {
        return Err("server binary must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o111 == 0 {
            return Err("server binary is not executable".into());
        }
    }
    let canonical = std::fs::canonicalize(path).map_err(|e| format!("canonicalize binary: {e}"))?;
    if !roots
        .iter()
        .any(|root| canonical == *root || path_is_within_root(&canonical, root))
    {
        return Err("server binary is outside the configured allowlist roots".into());
    }
    Ok(canonical)
}

pub fn validate_token_file(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.len() > 1024 || raw.contains('\0') {
        return Err("invalid token file path".into());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("token file path must be absolute in trusted config".into());
    }
    reject_symlink_components(path)?;
    let md =
        std::fs::symlink_metadata(path).map_err(|e| format!("token file not accessible: {e}"))?;
    if md.file_type().is_symlink() || is_reparse(&md) {
        return Err("refusing symlink/reparse token file".into());
    }
    if !md.is_file() {
        return Err("token file must be a regular file".into());
    }
    if md.len() > 64 * 1024 {
        return Err("token file exceeds 64 KiB cap".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!("token file mode must be 0600, found {mode:04o}"));
        }
    }
    std::fs::canonicalize(path).map_err(|e| format!("canonicalize token file: {e}"))
}

/// Only the exact `http://127.0.0.1:<port>` origin is accepted; never any
/// other host, scheme, credentials, path or query.
pub fn parse_loopback_api_url(raw: &str) -> Result<SocketAddr, String> {
    let rest = raw
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| "api_url must be exactly http://127.0.0.1:<port>".to_string())?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return Err("api_url must be exactly http://127.0.0.1:<port>".into());
    }
    let port: u16 = rest
        .parse()
        .map_err(|_| "api_url port must be 1..=65535".to_string())?;
    if port == 0 {
        return Err("api_url port must be 1..=65535".into());
    }
    Ok(SocketAddr::from(([127, 0, 0, 1], port)))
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
