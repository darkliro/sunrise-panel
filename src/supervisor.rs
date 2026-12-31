//! Local process supervisor for configured server binaries.
//!
//! Binaries come exclusively from trusted local configuration (`[server_binaries]`),
//! never from HTTP input. Spawning uses a direct `Command` with a fixed argv and a
//! sanitized environment; no shell is ever involved.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::server_api::{DiscoveredApi, LoopbackClient, discover_running_api};
use crate::store::{Store, now_ms};
use crate::wire::LifecycleOp;

pub const MAX_CONSOLE_LINES: usize = 500;
pub const MAX_CONSOLE_LINE_BYTES: usize = 2048;
pub const STOP_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Stopped,
    Starting,
    Running,
    Stopping,
}

pub type SupervisorState = ProcessState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleLine {
    pub seq: u64,
    pub ts_ms: u64,
    pub stream: String,
    pub level: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorErrorKind {
    InvalidBinary,
    Conflict,
    Io,
}

#[derive(Debug, Clone)]
pub struct SupervisorError {
    pub kind: SupervisorErrorKind,
    pub message: String,
}

impl SupervisorError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: SupervisorErrorKind::InvalidBinary,
            message: message.into(),
        }
    }
    fn conflict(message: impl Into<String>) -> Self {
        Self {
            kind: SupervisorErrorKind::Conflict,
            message: message.into(),
        }
    }
    fn io(message: impl Into<String>) -> Self {
        Self {
            kind: SupervisorErrorKind::Io,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SupervisorError {}

struct ConsoleRing {
    lines: VecDeque<ConsoleLine>,
    next_seq: u64,
}

impl ConsoleRing {
    fn new() -> Self {
        Self {
            lines: VecDeque::new(),
            next_seq: 1,
        }
    }

    fn push(&mut self, stream: &str, level: &str, text: String) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.lines.len() >= MAX_CONSOLE_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(ConsoleLine {
            seq,
            ts_ms: now_ms(),
            stream: stream.to_string(),
            level: level.to_string(),
            text,
        });
    }
}

struct ServerSlot {
    state: ProcessState,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pid: Option<u32>,
    ring: Arc<Mutex<ConsoleRing>>,
}

impl ServerSlot {
    fn new() -> Self {
        Self {
            state: ProcessState::Stopped,
            child: None,
            stdin: None,
            pid: None,
            ring: Arc::new(Mutex::new(ConsoleRing::new())),
        }
    }
}

impl Drop for ServerSlot {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let pid = self.pid.unwrap_or_else(|| child.id());
            kill_tree(pid, child);
        }
    }
}

pub struct ProcessSupervisor {
    fixtures: bool,
    server_root: PathBuf,
    allowlist: Vec<PathBuf>,
    roots: Vec<PathBuf>,
    binaries: BTreeMap<String, String>,
    configured_servers: HashMap<String, crate::config::ServerConfig>,
    stop_timeout: Duration,
    store: Arc<Store>,
    slots: Mutex<HashMap<String, Arc<Mutex<ServerSlot>>>>,
}

impl ProcessSupervisor {
    pub fn new(cfg: &Config, server_root: PathBuf, store: Arc<Store>) -> Self {
        let timeout = Duration::from_secs(cfg.stop_timeout_secs.max(1));
        Self::with_stop_timeout(cfg, server_root, store, timeout)
    }

    pub fn with_stop_timeout(
        cfg: &Config,
        server_root: PathBuf,
        store: Arc<Store>,
        stop_timeout: Duration,
    ) -> Self {
        let mut roots = vec![server_root.clone()];
        for raw in [cfg.server_data_root.as_deref(), cfg.config_root.as_deref()]
            .into_iter()
            .flatten()
        {
            if !raw.trim().is_empty() {
                roots.push(PathBuf::from(raw));
            }
        }
        Self {
            fixtures: cfg.fixtures,
            server_root,
            allowlist: cfg
                .server_binary_allowlist
                .iter()
                .map(PathBuf::from)
                .collect(),
            roots,
            binaries: cfg.server_binaries.clone(),
            configured_servers: cfg
                .servers
                .iter()
                .map(|s| (s.id.clone(), s.clone()))
                .collect(),
            stop_timeout,
            store,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn stop_timeout(&self) -> Duration {
        self.stop_timeout
    }

    pub fn fixtures_enabled(&self) -> bool {
        self.fixtures
    }

    fn slot(&self, server_id: &str) -> Arc<Mutex<ServerSlot>> {
        let mut map = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(server_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(ServerSlot::new())))
            .clone()
    }

    fn configured_binary(&self, server_id: &str) -> Option<&str> {
        self.binaries
            .get(server_id)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn simulated(&self, server_id: &str) -> bool {
        self.fixtures && self.configured_binary(server_id).is_none()
    }

    fn canonical_server_root(&self) -> Result<PathBuf, SupervisorError> {
        std::fs::create_dir_all(&self.server_root)
            .map_err(|e| SupervisorError::io(format!("create server root: {e}")))?;
        reject_symlink_components(&self.server_root)?;
        std::fs::canonicalize(&self.server_root)
            .map_err(|e| SupervisorError::io(format!("canonicalize server root: {e}")))
    }

    fn validate_safe_id(server_id: &str) -> Result<(), SupervisorError> {
        if server_id.is_empty()
            || server_id.len() > 64
            || server_id == "."
            || server_id == ".."
            || server_id.contains('/')
            || server_id.contains('\\')
            || server_id.chars().any(|c| c.is_control())
        {
            return Err(SupervisorError::conflict("invalid server id"));
        }
        Ok(())
    }

    /// Validate a configured binary path: no symlinks/reparse points, regular
    /// executable file, canonical path confined to the server root or allowlist.
    pub fn validate_binary_path(&self, raw: &Path) -> Result<PathBuf, SupervisorError> {
        let raw_str = raw
            .to_str()
            .ok_or_else(|| SupervisorError::invalid("binary path is not valid UTF-8"))?;
        if raw_str.is_empty() || raw_str.len() > 1024 || raw_str.contains('\0') {
            return Err(SupervisorError::invalid("invalid binary path"));
        }
        if !raw.is_absolute() {
            return Err(SupervisorError::invalid(
                "binary path must be absolute in trusted config",
            ));
        }
        reject_symlink_components(raw)?;
        let md = std::fs::symlink_metadata(raw)
            .map_err(|e| SupervisorError::invalid(format!("binary not accessible: {e}")))?;
        if md.file_type().is_symlink() || is_reparse(&md) {
            return Err(SupervisorError::invalid(
                "refusing symlink/reparse point as server binary",
            ));
        }
        if !md.is_file() {
            return Err(SupervisorError::invalid(
                "server binary must be a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if md.permissions().mode() & 0o111 == 0 {
                return Err(SupervisorError::invalid("server binary is not executable"));
            }
        }
        let canonical = std::fs::canonicalize(raw)
            .map_err(|e| SupervisorError::invalid(format!("canonicalize binary: {e}")))?;
        let root = self.canonical_server_root()?;
        let mut allowed = canonical.starts_with(&root);
        if !allowed {
            let mut extra: Vec<PathBuf> = self.allowlist.clone();
            extra.extend(self.roots.iter().cloned());
            for entry in &extra {
                let resolved = match std::fs::canonicalize(entry) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let is_dir = std::fs::metadata(&resolved)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if (is_dir && canonical.starts_with(&resolved)) || canonical == resolved {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return Err(SupervisorError::invalid(
                "server binary is outside the server root and config allowlist",
            ));
        }
        Ok(canonical)
    }

    fn resolve_binary(&self, server_id: &str) -> Result<PathBuf, SupervisorError> {
        if let Some(configured) = self.configured_servers.get(server_id)
            && let Some(raw) = configured.binary.as_deref()
            && !raw.trim().is_empty()
        {
            return self.validate_binary_path(Path::new(raw));
        }
        if let Some(raw) = self.configured_binary(server_id) {
            return self.validate_binary_path(Path::new(raw));
        }
        if let Some(configured) = self.configured_servers.get(server_id) {
            let exe = if cfg!(windows) {
                "sunrise-server.exe"
            } else {
                "sunrise-server"
            };
            return self.validate_binary_path(&Path::new(&configured.dir).join(exe));
        }
        Err(SupervisorError::invalid(format!(
            "no local server binary configured for {server_id}; failing closed"
        )))
    }

    fn canonical_cwd(&self, server_id: &str) -> Result<PathBuf, SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if let Some(configured) = self.configured_servers.get(server_id) {
            let raw_dir = Path::new(&configured.dir);
            reject_symlink_components(raw_dir)?;
            let md = std::fs::symlink_metadata(raw_dir)
                .map_err(|e| SupervisorError::io(format!("stat server directory: {e}")))?;
            if md.file_type().is_symlink() || is_reparse(&md) || !md.is_dir() {
                return Err(SupervisorError::invalid(
                    "server working directory must be a real directory",
                ));
            }
            let canonical = std::fs::canonicalize(raw_dir)
                .map_err(|e| SupervisorError::io(format!("canonicalize cwd: {e}")))?;
            let allowed = self.roots.iter().chain(self.allowlist.iter()).any(|root| {
                std::fs::canonicalize(root)
                    .map(|r| canonical.starts_with(&r))
                    .unwrap_or(false)
            });
            if !allowed {
                return Err(SupervisorError::invalid(
                    "server working directory escapes configured roots",
                ));
            }
            return Ok(canonical);
        }
        let root = self.canonical_server_root()?;
        let raw_dir = self.server_root.join(server_id);
        std::fs::create_dir_all(&raw_dir)
            .map_err(|e| SupervisorError::io(format!("create server directory: {e}")))?;
        reject_symlink_components(&raw_dir)?;
        let md = std::fs::symlink_metadata(&raw_dir)
            .map_err(|e| SupervisorError::io(format!("stat server directory: {e}")))?;
        if md.file_type().is_symlink() || is_reparse(&md) || !md.is_dir() {
            return Err(SupervisorError::invalid(
                "server working directory must be a real directory",
            ));
        }
        let canonical = std::fs::canonicalize(&raw_dir)
            .map_err(|e| SupervisorError::io(format!("canonicalize cwd: {e}")))?;
        if !canonical.starts_with(&root) {
            return Err(SupervisorError::invalid(
                "server working directory escapes server root",
            ));
        }
        Ok(canonical)
    }

    fn refresh_slot(slot: &mut ServerSlot) {
        if matches!(slot.state, ProcessState::Running | ProcessState::Stopping) {
            let exited = match slot.child.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
                None => false,
            };
            if exited {
                slot.child = None;
                slot.stdin = None;
                slot.pid = None;
                slot.state = ProcessState::Stopped;
            }
        }
    }

    pub fn refresh_all(&self) {
        let slots: Vec<Arc<Mutex<ServerSlot>>> = {
            let map = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            map.values().cloned().collect()
        };
        for slot in slots {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
        }
    }

    /// Discover a running `sunrise-server` from `<dir>/.sunrise/api.json`
    /// even when it was not spawned by this supervisor. Invalid, stale or
    /// non-loopback discovery files fail closed to `Ok(None)`.
    pub fn discover_api(&self, server_id: &str) -> Result<Option<DiscoveredApi>, String> {
        let Some(configured) = self.configured_servers.get(server_id) else {
            return Ok(None);
        };
        discover_running_api(Path::new(&configured.dir))
    }

    fn external_discovery(&self, server_id: &str) -> Option<DiscoveredApi> {
        if self.simulated(server_id) {
            return None;
        }
        self.discover_api(server_id).ok().flatten()
    }

    /// Build the loopback API client for a configured server, including an
    /// externally running server discovered via `.sunrise/api.json`.
    pub fn api_client(&self, server_id: &str) -> Result<LoopbackClient, String> {
        let configured = self
            .configured_servers
            .get(server_id)
            .ok_or_else(|| format!("unknown configured server {server_id}"))?;
        LoopbackClient::from_server(configured)
    }

    /// Query the live `/api/v1/status` payload using `http://127.0.0.1:<port>`
    /// and the discovered or configured bearer token.
    pub fn live_status(&self, server_id: &str) -> Result<serde_json::Value, String> {
        self.api_client(server_id)?.status()
    }

    pub fn state(&self, server_id: &str) -> ProcessState {
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state == ProcessState::Stopped && self.external_discovery(server_id).is_some() {
            return ProcessState::Running;
        }
        guard.state
    }

    pub fn is_running(&self, server_id: &str) -> bool {
        self.state(server_id) == ProcessState::Running
    }

    pub fn pid(&self, server_id: &str) -> Option<u32> {
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state == ProcessState::Running {
            return guard.pid;
        }
        if guard.state == ProcessState::Stopped {
            return self.external_discovery(server_id).map(|d| d.pid);
        }
        guard.pid
    }

    pub fn ring_lines(&self, server_id: &str, limit: usize) -> Vec<ConsoleLine> {
        let slot = self.slot(server_id);
        let guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        let ring = guard.ring.lock().unwrap_or_else(|p| p.into_inner());
        let cap = limit.min(MAX_CONSOLE_LINES);
        let skip = ring.lines.len().saturating_sub(cap);
        ring.lines.iter().skip(skip).cloned().collect()
    }

    pub fn console_lines(&self, server_id: &str, limit: usize) -> Vec<ConsoleLine> {
        self.ring_lines(server_id, limit)
    }

    pub fn console_line_texts(&self, server_id: &str) -> Vec<String> {
        self.ring_lines(server_id, MAX_CONSOLE_LINES)
            .into_iter()
            .map(|l| l.text)
            .collect()
    }

    pub fn preflight_lifecycle(
        &self,
        server_id: &str,
        op: LifecycleOp,
    ) -> Result<(), SupervisorError> {
        if self.simulated(server_id) {
            return Ok(());
        }
        Self::validate_safe_id(server_id)?;
        match op {
            LifecycleOp::Start => {
                if self.external_discovery(server_id).is_some() {
                    return Err(SupervisorError::conflict("server is already running"));
                }
                self.resolve_binary(server_id)?;
                self.canonical_cwd(server_id)?;
                let slot = self.slot(server_id);
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                Self::refresh_slot(&mut guard);
                if guard.state != ProcessState::Stopped
                    || self.external_discovery(server_id).is_some()
                {
                    return Err(SupervisorError::conflict("server is already running"));
                }
            }
            LifecycleOp::Restart => {
                self.resolve_binary(server_id)?;
                self.canonical_cwd(server_id)?;
                let slot = self.slot(server_id);
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                Self::refresh_slot(&mut guard);
                if matches!(guard.state, ProcessState::Starting | ProcessState::Stopping) {
                    return Err(SupervisorError::conflict(
                        "server lifecycle transition already in progress",
                    ));
                }
            }
            LifecycleOp::GracefulStop | LifecycleOp::Kill => {
                let slot = self.slot(server_id);
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                Self::refresh_slot(&mut guard);
                if matches!(guard.state, ProcessState::Starting | ProcessState::Stopping) {
                    return Err(SupervisorError::conflict(
                        "server lifecycle transition already in progress",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn preflight_console(&self, server_id: &str) -> Result<(), SupervisorError> {
        if self.simulated(server_id) {
            return Ok(());
        }
        Self::validate_safe_id(server_id)?;
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state == ProcessState::Running {
            return Ok(());
        }
        drop(guard);
        if self.external_discovery(server_id).is_some() {
            return Ok(());
        }
        Err(SupervisorError::conflict(
            "server is not running; console command rejected",
        ))
    }

    pub fn start(&self, server_id: &str) -> Result<(), SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if self.simulated(server_id) {
            let slot = self.slot(server_id);
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            if guard.state != ProcessState::Stopped {
                return Err(SupervisorError::conflict("server is already running"));
            }
            guard.state = ProcessState::Running;
            return Ok(());
        }
        if self.external_discovery(server_id).is_some() {
            return Err(SupervisorError::conflict("server is already running"));
        }
        let binary = self.resolve_binary(server_id)?;
        let cwd = self.canonical_cwd(server_id)?;
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state != ProcessState::Stopped || self.external_discovery(server_id).is_some() {
            return Err(SupervisorError::conflict("server is already running"));
        }
        guard.state = ProcessState::Starting;
        let spawn_res = build_command(&binary, &cwd).spawn();
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                guard.state = ProcessState::Stopped;
                return Err(SupervisorError::io(format!("spawn server: {e}")));
            }
        };
        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let ring = guard.ring.clone();
        if let Some(out) = stdout {
            spawn_reader(
                out,
                "stdout",
                "info",
                server_id.to_string(),
                ring.clone(),
                self.store.clone(),
            );
        }
        if let Some(err) = stderr {
            spawn_reader(
                err,
                "stderr",
                "warn",
                server_id.to_string(),
                ring,
                self.store.clone(),
            );
        }
        guard.child = Some(child);
        guard.stdin = stdin;
        guard.pid = Some(pid);
        guard.state = ProcessState::Running;
        Ok(())
    }

    pub fn stop_graceful(&self, server_id: &str) -> Result<(), SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if self.simulated(server_id) {
            let slot = self.slot(server_id);
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            guard.state = ProcessState::Stopped;
            return Ok(());
        }
        let slot = self.slot(server_id);
        {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            if guard.state == ProcessState::Stopped {
                return Ok(());
            }
            if guard.state == ProcessState::Stopping {
                return Err(SupervisorError::conflict("server is already stopping"));
            }
            guard.state = ProcessState::Stopping;
            if let Some(stdin) = guard.stdin.as_mut() {
                let _ = stdin.write_all(b"stop\n");
                let _ = stdin.flush();
            }
            guard.stdin = None;
        }
        let deadline = Instant::now() + self.stop_timeout;
        loop {
            let done = {
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                match guard.child.as_mut() {
                    Some(child) => match child.try_wait() {
                        Ok(Some(_)) | Err(_) => true,
                        Ok(None) => false,
                    },
                    None => true,
                }
            };
            if done || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        let still_running = match guard.child.as_mut() {
            Some(child) => !matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
            None => false,
        };
        if still_running {
            let stored_pid = guard.pid.unwrap_or(0);
            if let Some(child) = guard.child.as_mut() {
                let pid = if stored_pid == 0 {
                    child.id()
                } else {
                    stored_pid
                };
                kill_tree(pid, child);
            }
        }
        guard.child = None;
        guard.stdin = None;
        guard.pid = None;
        guard.state = ProcessState::Stopped;
        Ok(())
    }

    pub fn shutdown_all(&self) {
        let slots: Vec<Arc<Mutex<ServerSlot>>> = {
            let map = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            map.values().cloned().collect()
        };
        for slot in &slots {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            if guard.state == ProcessState::Running {
                guard.state = ProcessState::Stopping;
                if let Some(stdin) = guard.stdin.as_mut() {
                    let _ = stdin.write_all(b"stop\n");
                    let _ = stdin.flush();
                }
                guard.stdin = None;
            }
        }
        let deadline = Instant::now() + self.stop_timeout.min(Duration::from_secs(5));
        loop {
            let mut all_done = true;
            for slot in &slots {
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                if matches!(guard.state, ProcessState::Stopping)
                    && let Some(child) = guard.child.as_mut()
                    && !matches!(child.try_wait(), Ok(Some(_)) | Err(_))
                {
                    all_done = false;
                }
            }
            if all_done || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        for slot in &slots {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            let stored_pid = guard.pid.unwrap_or(0);
            if let Some(child) = guard.child.as_mut() {
                let pid = if stored_pid == 0 {
                    child.id()
                } else {
                    stored_pid
                };
                kill_tree(pid, child);
            }
            guard.child = None;
            guard.stdin = None;
            guard.pid = None;
            guard.state = ProcessState::Stopped;
        }
    }

    pub fn shutdown_and_reap(&self) {
        self.shutdown_all();
    }

    pub fn stop(&self, server_id: &str) -> Result<(), SupervisorError> {
        self.stop_graceful(server_id)
    }

    pub fn kill(&self, server_id: &str) -> Result<(), SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if self.simulated(server_id) {
            let slot = self.slot(server_id);
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            guard.state = ProcessState::Stopped;
            return Ok(());
        }
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if matches!(guard.state, ProcessState::Starting | ProcessState::Stopping) {
            return Err(SupervisorError::conflict(
                "server lifecycle transition already in progress",
            ));
        }
        guard.state = ProcessState::Stopping;
        let pid = guard.pid.unwrap_or(0);
        if let Some(child) = guard.child.as_mut() {
            let pid = if pid == 0 { child.id() } else { pid };
            kill_tree(pid, child);
        }
        guard.child = None;
        guard.stdin = None;
        guard.pid = None;
        guard.state = ProcessState::Stopped;
        Ok(())
    }

    pub fn restart(&self, server_id: &str) -> Result<(), SupervisorError> {
        self.preflight_lifecycle(server_id, LifecycleOp::Restart)?;
        if self.simulated(server_id) {
            let slot = self.slot(server_id);
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            Self::refresh_slot(&mut guard);
            guard.state = ProcessState::Running;
            return Ok(());
        }
        if self.is_running(server_id) {
            self.stop_graceful(server_id)?;
        }
        self.start(server_id)
    }

    pub fn apply_lifecycle(&self, server_id: &str, op: LifecycleOp) -> Result<(), SupervisorError> {
        match op {
            LifecycleOp::Start => self.start(server_id),
            LifecycleOp::GracefulStop => self.stop_graceful(server_id),
            LifecycleOp::Restart => self.restart(server_id),
            LifecycleOp::Kill => self.kill(server_id),
        }
    }

    pub fn send_console(&self, server_id: &str, command: &str) -> Result<(), SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if command.contains('\n')
            || command.contains('\r')
            || command.contains('\0')
            || command.chars().any(|c| c.is_control())
        {
            return Err(SupervisorError::conflict(
                "console command contains forbidden control characters",
            ));
        }
        if self.simulated(server_id) {
            return Ok(());
        }
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state == ProcessState::Running {
            return write_stdin_line(&mut guard, command);
        }
        drop(guard);
        let Some(discovered) = self.external_discovery(server_id) else {
            return Err(SupervisorError::conflict("server is not running"));
        };
        let client = LoopbackClient::from_discovery(&discovered)
            .map_err(|e| SupervisorError::io(format!("server API client: {e}")))?;
        let reply = client
            .command(command)
            .map_err(|e| SupervisorError::io(format!("server API command: {e}")))?;
        if let Some(lines) = reply.get("lines").and_then(|v| v.as_array()) {
            let slot = self.slot(server_id);
            let guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            let mut ring = guard.ring.lock().unwrap_or_else(|p| p.into_inner());
            for line in lines.iter().filter_map(|l| l.as_str()) {
                let level = if line.contains("WARN") {
                    "warn"
                } else if line.contains("ERROR") || line.contains("FATAL") {
                    "error"
                } else {
                    "info"
                };
                ring.push("stdout", level, line.to_string());
            }
        }
        Ok(())
    }

    pub fn send_command(&self, server_id: &str, command: &str) -> Result<(), SupervisorError> {
        self.send_console(server_id, command)
    }

    /// Consistency hook for backups: when a real server is running, send
    /// `save-off` + `save-all flush`; returns true when a matching `save-on` is owed.
    pub fn begin_backup(&self, server_id: &str) -> Result<bool, SupervisorError> {
        Self::validate_safe_id(server_id)?;
        if self.simulated(server_id) {
            return Ok(false);
        }
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        match guard.state {
            ProcessState::Stopped => Ok(false),
            ProcessState::Running => {
                write_stdin_line(&mut guard, "save-off")?;
                if let Err(e) = write_stdin_line(&mut guard, "save-all flush") {
                    let _ = write_stdin_line(&mut guard, "save-on");
                    return Err(e);
                }
                Ok(true)
            }
            ProcessState::Starting | ProcessState::Stopping => Err(SupervisorError::conflict(
                "server lifecycle transition in progress; backup rejected",
            )),
        }
    }

    pub fn end_backup(&self, server_id: &str, save_on_owed: bool) -> Result<(), SupervisorError> {
        if !save_on_owed || self.simulated(server_id) {
            return Ok(());
        }
        let slot = self.slot(server_id);
        let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
        Self::refresh_slot(&mut guard);
        if guard.state == ProcessState::Running {
            write_stdin_line(&mut guard, "save-on")?;
        }
        Ok(())
    }
}

fn write_stdin_line(slot: &mut ServerSlot, line: &str) -> Result<(), SupervisorError> {
    let Some(stdin) = slot.stdin.as_mut() else {
        return Err(SupervisorError::conflict("server stdin is unavailable"));
    };
    stdin
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|_| stdin.flush())
        .map_err(|e| SupervisorError::io(format!("write server stdin: {e}")))
}

fn build_command(binary: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(binary);
    // Fixed argv only: no shell, no user-supplied arguments.
    cmd.arg("--dir").arg(cwd).arg("run");
    cmd.current_dir(cwd);
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("HOME", cwd.as_os_str());
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        if let Some(root) = std::env::var_os("TEMP") {
            cmd.env("TEMP", root);
        }
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    stream: &'static str,
    level: &'static str,
    server_id: String,
    ring: Arc<Mutex<ConsoleRing>>,
    store: Arc<Store>,
) {
    thread::spawn(move || {
        read_bounded_lines(reader, |text| {
            let clean = sanitize_line(&text);
            if let Ok(mut r) = ring.lock() {
                r.push(stream, level, clean.clone());
            }
            store.append_log(&server_id, level, "console", &clean);
        });
    });
}

fn sanitize_line(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect();
    if cleaned.chars().count() > MAX_CONSOLE_LINE_BYTES {
        cleaned.chars().take(MAX_CONSOLE_LINE_BYTES).collect()
    } else {
        cleaned
    }
}

fn read_bounded_lines<R: Read>(mut reader: R, mut on_line: impl FnMut(String)) {
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    let mut truncated = false;
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &byte in &chunk[..n] {
            if byte == b'\n' {
                let mut text = String::from_utf8_lossy(&buf).into_owned();
                if text.ends_with('\r') {
                    text.pop();
                }
                if truncated {
                    text.push_str(" [truncated]");
                }
                on_line(text);
                buf.clear();
                truncated = false;
            } else if !truncated {
                if buf.len() < MAX_CONSOLE_LINE_BYTES {
                    buf.push(byte);
                } else {
                    truncated = true;
                }
            }
        }
    }
    if !buf.is_empty() || truncated {
        let mut text = String::from_utf8_lossy(&buf).into_owned();
        if truncated {
            text.push_str(" [truncated]");
        }
        on_line(text);
    }
}

#[cfg(unix)]
fn kill_tree(pid: u32, child: &mut Child) {
    if pid > 1 {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn kill_tree(_pid: u32, child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn reject_symlink_components(path: &Path) -> Result<(), SupervisorError> {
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
                    return Err(SupervisorError::invalid(format!(
                        "refusing symlink/reparse path component: {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SupervisorError::io(format!("stat path component: {e}"))),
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
