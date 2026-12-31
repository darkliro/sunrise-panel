//! Loopback-only client for a configured `sunrise-server` control API.
//!
//! The upstream origin is fixed by trusted `panel.toml` config to
//! `http://127.0.0.1:<port>`, or auto-discovered from
//! `<server_dir>/.sunrise/api.json` (strict loopback address only); request
//! paths are constrained to `/api/v1/*`, redirects are never followed,
//! responses are bounded, and the bearer token is never logged or exposed in
//! errors.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::config::{
    ServerConfig, parse_loopback_api_url, reject_symlink_components, validate_token_file,
};

pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_API_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Parsed contents of `<server_dir>/.sunrise/api.json`.
#[derive(Clone)]
pub struct DiscoveredApi {
    pub address: SocketAddr,
    pub pid: u32,
    pub token: String,
}

impl fmt::Debug for DiscoveredApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredApi")
            .field("address", &self.address)
            .field("pid", &self.pid)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl DiscoveredApi {
    pub fn is_pid_alive(&self) -> bool {
        pid_is_alive(self.pid)
    }
}

pub type ApiDiscovery = DiscoveredApi;

pub struct LoopbackClient {
    addr: SocketAddr,
    token: String,
    timeout: Duration,
    max_bytes: usize,
}

impl fmt::Debug for LoopbackClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackClient")
            .field("addr", &self.addr)
            .field("token", &"[redacted]")
            .field("timeout", &self.timeout)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl LoopbackClient {
    /// Build a client from trusted server config. A live `<dir>/.sunrise/api.json`
    /// wins over the configured `api_url` because the control API binds an
    /// ephemeral loopback port; the token comes from `api_token_file` when set,
    /// otherwise from the discovered JSON.
    pub fn from_server(server: &ServerConfig) -> Result<Self, String> {
        let dir = Path::new(&server.dir);
        let token_file = server.api_token_file.as_deref().map(PathBuf::from);
        let running = discover_running_api(dir).ok().flatten();
        let addr = if let Some(found) = &running {
            found.address
        } else if let Some(url) = server.api_url.as_deref() {
            parse_loopback_api_url(url)?
        } else {
            discover_api(dir)?.map(|d| d.address).ok_or_else(|| {
                "server has no configured api_url or .sunrise/api.json".to_string()
            })?
        };
        let token = match (&token_file, &running) {
            (Some(_), _) => read_api_token(dir, token_file.as_deref())?,
            (None, Some(found)) => found.token.clone(),
            (None, None) => read_api_token(dir, None)?,
        };
        Ok(Self {
            addr,
            token,
            timeout: IO_TIMEOUT,
            max_bytes: MAX_RESPONSE_BYTES,
        })
    }

    pub fn from_discovery(discovered: &DiscoveredApi) -> Result<Self, String> {
        Self::from_loopback_token(discovered.address, discovered.token.clone())
    }

    pub fn from_loopback_token(addr: SocketAddr, token: String) -> Result<Self, String> {
        if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || addr.port() == 0 {
            return Err("upstream address must be exactly 127.0.0.1:<port>".into());
        }
        validate_bearer_token(&token)?;
        Ok(Self {
            addr,
            token,
            timeout: IO_TIMEOUT,
            max_bytes: MAX_RESPONSE_BYTES,
        })
    }

    pub fn with_limits(mut self, timeout: Duration, max_bytes: usize) -> Self {
        self.timeout = timeout;
        self.max_bytes = max_bytes;
        self
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<UpstreamResponse, String> {
        let method = method.trim().to_ascii_uppercase();
        if method != "GET" && method != "POST" {
            return Err("upstream method must be GET or POST".into());
        }
        validate_api_path(path)?;
        if body.is_some_and(|b| b.len() > self.max_bytes) {
            return Err("upstream request body exceeds cap".into());
        }
        if self.addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err("upstream address must be exactly 127.0.0.1".into());
        }
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout.min(CONNECT_TIMEOUT))
            .map_err(|e| format!("connect upstream: {e}"))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("set upstream read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("set upstream write timeout: {e}"))?;
        let body = body.unwrap_or(&[]);
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            self.token,
            body.len()
        );
        head.push_str("Content-Type: application/json\r\n\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|_| {
                if body.is_empty() {
                    Ok(())
                } else {
                    stream.write_all(body)
                }
            })
            .and_then(|_| stream.flush())
            .map_err(|e| format!("write upstream request: {e}"))?;

        let header_cap = self.max_bytes.saturating_add(MAX_HEADER_BYTES);
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut header_end = None;
        loop {
            let n = match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read upstream response: {e}")),
            };
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(pos) = find_header_end(&raw) {
                    header_end = Some(pos);
                } else if raw.len() > MAX_HEADER_BYTES {
                    return Err("upstream response headers exceed cap".into());
                }
            }
            if let Some(pos) = header_end {
                let body_len = raw.len().saturating_sub(pos);
                if body_len > self.max_bytes {
                    return Err("upstream response exceeds cap".into());
                }
            } else if raw.len() > header_cap {
                return Err("upstream response exceeds cap".into());
            }
        }
        let Some(pos) = header_end else {
            return Err("upstream response missing headers".into());
        };
        let head_text = String::from_utf8_lossy(&raw[..pos]).into_owned();
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "upstream response has invalid status line".to_string())?;
        let mut content_type = None;
        let mut content_length = None;
        for line in lines {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-type" => content_type = Some(val.to_string()),
                "content-length" => content_length = val.parse::<usize>().ok(),
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    return Err("upstream chunked response is not supported".into());
                }
                _ => {}
            }
        }
        if (300..400).contains(&status) {
            return Err("upstream redirect refused".into());
        }
        let body = raw[pos..].to_vec();
        if let Some(len) = content_length {
            if len > self.max_bytes {
                return Err("upstream response exceeds cap".into());
            }
            if body.len() < len {
                return Err("upstream response truncated".into());
            }
            if body.len() > len {
                return Err("upstream response exceeded declared length".into());
            }
        }
        Ok(UpstreamResponse {
            status,
            content_type,
            body,
        })
    }

    pub fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let encoded = match body {
            Some(v) => Some(serde_json::to_vec(v).map_err(|e| format!("encode body: {e}"))?),
            None => None,
        };
        let res = self.request(method, path, encoded.as_deref())?;
        if res.status != 200 {
            return Err(format!("upstream returned HTTP {}", res.status));
        }
        serde_json::from_slice(&res.body).map_err(|e| format!("decode upstream JSON: {e}"))
    }

    pub fn status(&self) -> Result<Value, String> {
        self.request_json("GET", "/api/v1/status", None)
    }

    pub fn logs_since(&self, since: u64) -> Result<Value, String> {
        self.request_json("GET", &format!("/api/v1/logs?since={since}"), None)
    }

    pub fn players(&self) -> Result<Value, String> {
        self.request_json("GET", "/api/v1/players", None)
    }

    pub fn command(&self, line: &str) -> Result<Value, String> {
        self.request_json(
            "POST",
            "/api/v1/command",
            Some(&serde_json::json!({ "line": line })),
        )
    }
}

/// Normalized live view of `GET /api/v1/status` from `sunrise-server`.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveStatus {
    pub phase: String,
    pub online_players: u32,
    pub max_players: u32,
    pub tps: Option<f64>,
    pub mspt: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub engine_pid: Option<u32>,
    pub version: Option<String>,
}

/// Parse the real `sunrise-server` status payload:
/// `sample.game.players`, `sample.game.max_players`, `sample.game.tps`,
/// `sample.game.mspt.average`, `sample.rss_bytes`, `sample.engine_pid`.
/// Older/simpler payloads with flat fields are accepted as fallbacks.
pub fn parse_live_status(value: &Value) -> Option<LiveStatus> {
    let phase = value.get("phase")?.as_str()?.to_string();
    let sample = value.get("sample").unwrap_or(&Value::Null);
    let game = sample.get("game").unwrap_or(&Value::Null);
    let players = game
        .get("players")
        .and_then(|p| p.as_array().map(|a| a.len() as u64).or_else(|| p.as_u64()))
        .or_else(|| sample.get("players").and_then(Value::as_u64))
        .or_else(|| value.get("players").and_then(Value::as_u64))
        .unwrap_or(0);
    let max_players = game
        .get("max_players")
        .and_then(Value::as_u64)
        .or_else(|| sample.get("max_players").and_then(Value::as_u64))
        .or_else(|| value.get("max_players").and_then(Value::as_u64))
        .unwrap_or(0);
    let tps = game
        .get("tps")
        .and_then(Value::as_f64)
        .or_else(|| sample.get("tps").and_then(Value::as_f64))
        .or_else(|| value.get("tps").and_then(Value::as_f64));
    let mspt = game
        .get("mspt")
        .and_then(|m| {
            m.get("average")
                .and_then(Value::as_f64)
                .or_else(|| m.as_f64())
        })
        .or_else(|| sample.get("mspt").and_then(Value::as_f64))
        .or_else(|| value.get("mspt").and_then(Value::as_f64));
    let rss_bytes = sample
        .get("rss_bytes")
        .and_then(Value::as_u64)
        .or_else(|| value.get("rss_bytes").and_then(Value::as_u64));
    let engine_pid = sample
        .get("pid")
        .and_then(Value::as_u64)
        .or_else(|| value.get("engine_pid").and_then(Value::as_u64))
        .and_then(|p| u32::try_from(p).ok());
    let version = value
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    Some(LiveStatus {
        phase,
        online_players: u32::try_from(players).unwrap_or(u32::MAX),
        max_players: u32::try_from(max_players).unwrap_or(u32::MAX),
        tps,
        mspt,
        rss_bytes,
        engine_pid,
        version,
    })
}

/// Read VmRSS from `/proc/<pid>/status` (Linux only) as a metrics fallback.
pub fn read_proc_rss_bytes(pid: u32) -> Option<u64> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return kib.checked_mul(1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Read `max-players` from `<dir>/server.properties` as a fallback when the
/// API payload omits it. Rejects symlinks and paths escaping the server dir.
pub fn read_server_properties_max_players(server_dir: &Path) -> Option<u32> {
    if !server_dir.is_absolute() {
        return None;
    }
    reject_symlink_components(server_dir).ok()?;
    let dir = std::fs::canonicalize(server_dir).ok()?;
    let path = dir.join("server.properties");
    reject_symlink_components(&path).ok()?;
    let md = std::fs::symlink_metadata(&path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() || md.len() > 1024 * 1024 {
        return None;
    }
    let canonical = std::fs::canonicalize(&path).ok()?;
    if !canonical.starts_with(&dir) {
        return None;
    }
    let text = std::fs::read_to_string(&canonical).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("max-players=") {
            return rest.trim().parse::<u32>().ok().filter(|v| *v > 0);
        }
    }
    None
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn validate_api_path(path: &str) -> Result<(), String> {
    if !path.starts_with("/api/v1/") {
        return Err("upstream path must start with /api/v1/".into());
    }
    if path.len() > 2048
        || path.chars().any(|c| !c.is_ascii_graphic() || c == '#')
        || path.contains("://")
        || path.contains("..")
    {
        return Err("invalid upstream request path".into());
    }
    Ok(())
}

fn validate_bearer_token(token: &str) -> Result<(), String> {
    if token.is_empty()
        || token.len() > 512
        || token
            .chars()
            .any(|c| !c.is_ascii_graphic() || c == '"' || c == '\\')
    {
        return Err("invalid api token".into());
    }
    Ok(())
}

/// Strictly parse the `127.0.0.1:<port>` authority used by `api.json`.
pub fn parse_loopback_address(raw: &str) -> Result<SocketAddr, String> {
    let rest = raw
        .strip_prefix("127.0.0.1:")
        .ok_or_else(|| "api address must be exactly 127.0.0.1:<port>".to_string())?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return Err("api address must be exactly 127.0.0.1:<port>".into());
    }
    let port: u16 = rest
        .parse()
        .map_err(|_| "api address port must be 1..=65535".to_string())?;
    if port == 0 {
        return Err("api address port must be 1..=65535".into());
    }
    Ok(SocketAddr::from(([127, 0, 0, 1], port)))
}

/// Whether `pid` currently names a live (non-zombie) process.
pub fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if !std::fs::metadata(&proc_dir).is_ok_and(|md| md.is_dir()) {
            return false;
        }
        match std::fs::read_to_string(proc_dir.join("stat")) {
            Ok(stat) => {
                let state = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next());
                !matches!(state, Some("Z") | Some("X") | Some("x"))
            }
            Err(_) => false,
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None) {
            Ok(()) | Err(nix::errno::Errno::EPERM) => true,
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn pid_alive(pid: u32) -> bool {
    pid_is_alive(pid)
}

/// Parse `<server_dir>/.sunrise/api.json` securely. Returns `Ok(None)` when
/// the file does not exist; rejects symlinks, directory escapes, non-regular
/// or non-0600 files, non-loopback addresses and malformed tokens.
pub fn discover_api(server_dir: &Path) -> Result<Option<DiscoveredApi>, String> {
    if !server_dir.is_absolute() {
        return Err("server dir must be absolute".into());
    }
    reject_symlink_components(server_dir)?;
    let server_dir_canon = match std::fs::canonicalize(server_dir) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("canonicalize server dir: {e}")),
    };
    let path = server_dir_canon.join(".sunrise").join("api.json");
    reject_symlink_components(&path)?;
    let md = match std::fs::symlink_metadata(&path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("api file not accessible: {e}")),
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("refusing symlink or non-regular api file".into());
    }
    if md.len() > MAX_API_FILE_BYTES {
        return Err("api file exceeds 64 KiB cap".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!("api file mode must be 0600, found {mode:04o}"));
        }
    }
    let canonical =
        std::fs::canonicalize(&path).map_err(|e| format!("canonicalize api file: {e}"))?;
    if !canonical.starts_with(&server_dir_canon) {
        return Err("api file escapes server directory".into());
    }
    let raw = std::fs::read(&canonical).map_err(|e| format!("read api file: {e}"))?;
    let text = String::from_utf8(raw).map_err(|_| "api file is not UTF-8 JSON".to_string())?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("parse api file JSON: {e}"))?;
    let address = value
        .get("address")
        .and_then(Value::as_str)
        .ok_or_else(|| "api file JSON is missing address".to_string())?;
    let address = parse_loopback_address(address)?;
    let pid = value
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| "api file JSON is missing a valid pid".to_string())?;
    let token = value
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| "api file JSON is missing token".to_string())?
        .to_string();
    validate_bearer_token(&token)?;
    Ok(Some(DiscoveredApi {
        address,
        pid,
        token,
    }))
}

/// Same as [`discover_api`], but only returns a running server: the recorded
/// pid must still be alive (stale files fail closed to `Ok(None)`).
pub fn discover_running_api(server_dir: &Path) -> Result<Option<DiscoveredApi>, String> {
    match discover_api(server_dir)? {
        Some(discovered) if discovered.is_pid_alive() => Ok(Some(discovered)),
        _ => Ok(None),
    }
}

fn parse_token_text(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("token file is empty".into());
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => {
            if let Some(token) = map.get("token") {
                let token = token
                    .as_str()
                    .ok_or_else(|| "token file JSON token is not a string".to_string())?;
                return Ok(token.to_string());
            }
            Err("token file JSON is missing token".into())
        }
        Ok(_) => Err("token file JSON must be an object with token".into()),
        // Backwards-compatible raw text token file.
        Err(_) => Ok(trimmed.to_string()),
    }
}

/// Read the upstream bearer token from `api_token_file` or
/// `<server_dir>/.sunrise/api.json`. JSON files use their `"token"` field;
/// plain-text token files are still accepted. Rejects symlinks, escapes and
/// non-0600 files on Unix; errors never include the token or raw file contents.
pub fn read_api_token(server_dir: &Path, token_file: Option<&Path>) -> Result<String, String> {
    if !server_dir.is_absolute() {
        return Err("server dir must be absolute".into());
    }
    reject_symlink_components(server_dir)?;
    let server_dir_canon =
        std::fs::canonicalize(server_dir).map_err(|e| format!("canonicalize server dir: {e}"))?;
    let (path, default_location) = match token_file {
        Some(p) => (p.to_path_buf(), false),
        None => (server_dir_canon.join(".sunrise").join("api.json"), true),
    };
    if !path.is_absolute() {
        return Err("token file path must be absolute".into());
    }
    let canonical = if default_location {
        reject_symlink_components(&path)?;
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("token file not accessible: {e}"))?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err("refusing symlink or non-regular token file".into());
        }
        if md.len() > MAX_API_FILE_BYTES {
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
        let canonical =
            std::fs::canonicalize(&path).map_err(|e| format!("canonicalize token file: {e}"))?;
        if !canonical.starts_with(&server_dir_canon) {
            return Err("token file escapes server directory".into());
        }
        canonical
    } else {
        let raw = path.to_string_lossy();
        validate_token_file(&raw)?
    };
    let raw = std::fs::read(&canonical).map_err(|e| format!("read token file: {e}"))?;
    let text = String::from_utf8(raw).map_err(|_| "token file is not UTF-8".to_string())?;
    let token = parse_token_text(&text)?;
    validate_bearer_token(&token)?;
    Ok(token)
}

pub fn redact_token(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_string();
    }
    text.replace(token, "[redacted]")
}
