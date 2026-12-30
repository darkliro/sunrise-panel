//! Embedded SQLite WAL store for durable read-only panel data.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_LOG_BACKLOG_PER_SERVER: i64 = 2000;

pub const MAX_STEP_UP_TTL_SECS: u64 = 300;
pub const MAX_SCOPED_TOKEN_TTL_SECS: u64 = 365 * 24 * 60 * 60;
pub const SESSION_IDLE_TTL_SECS: u64 = 30 * 60;
pub const SESSION_ABSOLUTE_TTL_SECS: u64 = 8 * 60 * 60;

pub fn step_up_fingerprint(
    action_kind: &str,
    server_id: &str,
    resource: Option<&str>,
    expected_revision: Option<u64>,
) -> String {
    let canonical = format!(
        "step_up\n{}\n{}\n{}\n{}",
        action_kind,
        server_id,
        resource.unwrap_or(""),
        expected_revision.map(|r| r.to_string()).unwrap_or_default()
    );
    sha256_hex(canonical.as_bytes())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).map_err(|e| format!("OS CSPRNG unavailable: {e}"))?;
    Ok(buf)
}

pub fn make_uuidv7(ts_ms: u64) -> String {
    let rand = random_bytes(10).unwrap_or_else(|_| vec![0x5a; 10]);
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&ts_ms.to_be_bytes()[2..8]);
    bytes[6] = 0x70 | (rand[0] & 0x0f);
    bytes[7] = rand[1];
    bytes[8] = 0x80 | (rand[2] & 0x3f);
    bytes[9..16].copy_from_slice(&rand[3..10]);
    let h = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    pub prefix: String,
    pub name: String,
    pub read_only: bool,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRow {
    pub panel_id: String,
    pub plugin_id: String,
    pub node_id: Option<String>,
    pub server_id: Option<String>,
    pub json: String,
    pub received_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSnapshotRow {
    pub server_id: String,
    pub plugin_id: String,
    pub json: String,
    pub received_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub id: String,
    pub kind: String,
    pub server_id: Option<String>,
    pub sha256: String,
    pub size_bytes: u64,
    pub media_type: String,
    pub body: Vec<u8>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRecord {
    pub server_id: String,
    pub seq: u64,
    pub ts_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: i64,
    pub event_id: String,
    pub ts_ms: u64,
    pub actor: String,
    pub action_kind: String,
    pub summary: String,
    pub target: Option<String>,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub prev_hash: String,
    pub hash: String,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAgentRecord {
    pub node_id: String,
    pub label: String,
    pub secret: String,
    pub status: String,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredHeartbeat {
    pub node_id: String,
    pub payload: String,
    pub received_at_ms: u64,
    pub last_seen_ms: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
    path: String,
    fail_audits: AtomicBool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedTokenInfo {
    pub prefix: String,
    pub name: String,
    pub role: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub actor_id: String,
    pub role: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub csrf_token: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub last_seen_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepUpTicket {
    pub session_id: String,
    pub actor_id: String,
    pub action_kind: String,
    pub target_fingerprint: String,
    pub expected_revision: Option<u64>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpFailure {
    Invalid,
    Expired,
    Mismatch,
    AlreadyUsed,
}

impl StepUpFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid_step_up",
            Self::Expired => "expired_step_up",
            Self::Mismatch => "step_up_mismatch",
            Self::AlreadyUsed => "step_up_reused",
        }
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create data dir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=-8192;
             PRAGMA temp_store=MEMORY;
             PRAGMA busy_timeout=2000;
             CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS tokens(
                prefix TEXT PRIMARY KEY, hash TEXT NOT NULL, name TEXT NOT NULL,
                read_only INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS panel_snapshots(
                panel_id TEXT PRIMARY KEY, plugin_id TEXT NOT NULL, node_id TEXT,
                server_id TEXT, json TEXT NOT NULL, received_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS plugin_snapshots(
                server_id TEXT NOT NULL, plugin_id TEXT NOT NULL, json TEXT NOT NULL,
                received_at_ms INTEGER NOT NULL, PRIMARY KEY(server_id, plugin_id));
             CREATE TABLE IF NOT EXISTS audit_events(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
                ts_ms INTEGER NOT NULL, actor TEXT NOT NULL, action_kind TEXT NOT NULL,
                summary TEXT NOT NULL, target TEXT, before_sha256 TEXT, after_sha256 TEXT,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL, payload TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS log_lines(
                server_id TEXT NOT NULL, seq INTEGER NOT NULL, ts_ms INTEGER NOT NULL,
                level TEXT NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL,
                PRIMARY KEY(server_id, seq));
             CREATE TABLE IF NOT EXISTS scoped_tokens(
                prefix TEXT PRIMARY KEY, hash TEXT NOT NULL, name TEXT NOT NULL,
                role TEXT NOT NULL, scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS sessions(
                id_hash TEXT PRIMARY KEY, actor_id TEXT NOT NULL, role TEXT NOT NULL,
                scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL, csrf_token TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                last_seen_at_ms INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS step_up_tickets(
                token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                action_kind TEXT NOT NULL, target_fingerprint TEXT NOT NULL,
                expected_revision INTEGER, issued_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS evidence(
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, server_id TEXT, sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL, media_type TEXT NOT NULL, body BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS node_agents(
                node_id TEXT PRIMARY KEY, label TEXT NOT NULL, secret TEXT NOT NULL,
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER, last_seen_ms INTEGER);
             CREATE TABLE IF NOT EXISTS node_heartbeats(
                node_id TEXT PRIMARY KEY, payload TEXT NOT NULL,
                received_at_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS proxies(
                proxy_id TEXT PRIMARY KEY, state TEXT NOT NULL, revision INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS rolling_restarts(
                run_id TEXT PRIMARY KEY, state TEXT NOT NULL, revision INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL);",
        )
        .map_err(|e| format!("migrate sqlite: {e}"))?;
        let has_last_seen: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name='last_seen_at_ms'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        if !has_last_seen {
            conn.execute_batch(
                "ALTER TABLE sessions ADD COLUMN last_seen_at_ms INTEGER NOT NULL DEFAULT 0;
                 UPDATE sessions SET last_seen_at_ms=created_at_ms WHERE last_seen_at_ms=0;",
            )
            .map_err(|e| format!("migrate sessions: {e}"))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.display().to_string(),
            fail_audits: AtomicBool::new(false),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn issue_readonly_token(&self, name: &str) -> Result<(String, String), String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
            return Err("token name must be 1..=64 printable chars".into());
        }
        let random = random_bytes(36)?;
        let prefix = hex::encode(&random[..4]);
        let secret = hex::encode(&random[4..36]);
        let token = format!("sr_ro_{prefix}_{secret}");
        let hash = sha256_hex(token.as_bytes());
        let now = now_ms() as i64;
        self.lock()
            .execute(
                "INSERT INTO tokens(prefix, hash, name, read_only, created_at_ms, revoked) VALUES (?1, ?2, ?3, 1, ?4, 0)",
                params![prefix, hash, name, now],
            )
            .map_err(|e| format!("store token: {e}"))?;
        Ok((token, prefix))
    }

    pub fn list_tokens(&self) -> Vec<TokenInfo> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT prefix, name, read_only, created_at_ms FROM tokens WHERE revoked=0 ORDER BY created_at_ms")
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| {
            Ok(TokenInfo {
                prefix: r.get(0)?,
                name: r.get(1)?,
                read_only: r.get::<_, i64>(2)? != 0,
                created_at_ms: r.get::<_, i64>(3)? as u64,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn revoke_token(&self, prefix: &str) -> bool {
        self.lock()
            .execute(
                "UPDATE tokens SET revoked=1 WHERE prefix=?1",
                params![prefix],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn verify_token(&self, token: &str) -> Option<TokenInfo> {
        let mut parts = token.split('_');
        if parts.next()? != "sr" || parts.next()? != "ro" {
            return None;
        }
        let prefix = parts.next()?;
        let secret = parts.next()?;
        if parts.next().is_some() || prefix.len() != 8 || secret.len() != 64 {
            return None;
        }
        let stored: Option<(String, String, String, i64, i64)> = self
            .lock()
            .query_row(
                "SELECT prefix, hash, name, read_only, created_at_ms FROM tokens WHERE prefix=?1 AND revoked=0",
                params![prefix],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let (prefix, hash, name, read_only, created_at_ms) = stored?;
        let candidate = sha256_hex(token.as_bytes());
        if !constant_time_eq(candidate.as_bytes(), hash.as_bytes()) {
            return None;
        }
        Some(TokenInfo {
            prefix,
            name,
            read_only: read_only != 0,
            created_at_ms: created_at_ms as u64,
        })
    }

    pub fn set_fail_audits(&self, fail: bool) {
        self.fail_audits.store(fail, Ordering::SeqCst);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit_checked(
        &self,
        actor: &str,
        action_kind: &str,
        summary: &str,
        target: Option<&str>,
        before_sha256: Option<&str>,
        after_sha256: Option<&str>,
        payload: &str,
    ) -> Result<AuditRecord, String> {
        if self.fail_audits.load(Ordering::SeqCst) {
            return Err("audit_sink_unavailable".into());
        }
        let ts_ms = now_ms();
        let conn = self.lock();
        let (prev_hash, prev_seq): (String, i64) = conn
            .query_row(
                "SELECT hash, seq FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| ("0".repeat(64), 0));
        let event_id = make_uuidv7(ts_ms);
        let canonical = format!(
            "{prev_hash}|{event_id}|{ts_ms}|{actor}|{action_kind}|{summary}|{}|{}|{}|{payload}",
            target.unwrap_or(""),
            before_sha256.unwrap_or(""),
            after_sha256.unwrap_or(""),
        );
        let hash = sha256_hex(canonical.as_bytes());
        let seq = prev_seq + 1;
        conn.execute(
            "INSERT INTO audit_events(seq, event_id, ts_ms, actor, action_kind, summary, target,
                before_sha256, after_sha256, prev_hash, hash, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                seq,
                event_id,
                ts_ms as i64,
                actor,
                action_kind,
                summary,
                target,
                before_sha256,
                after_sha256,
                prev_hash,
                hash,
                payload
            ],
        )
        .map_err(|e| format!("audit write failed: {e}"))?;
        Ok(AuditRecord {
            seq,
            event_id,
            ts_ms,
            actor: actor.to_string(),
            action_kind: action_kind.to_string(),
            summary: summary.to_string(),
            target: target.map(str::to_string),
            before_sha256: before_sha256.map(str::to_string),
            after_sha256: after_sha256.map(str::to_string),
            prev_hash,
            hash,
            payload: payload.to_string(),
        })
    }

    pub fn issue_scoped_token(
        &self,
        name: &str,
        role: &str,
        scope_kind: &str,
        scope_id: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
            return Err("token name must be 1..=64 printable chars".into());
        }
        let random = random_bytes(36)?;
        let prefix = hex::encode(&random[..4]);
        let secret = hex::encode(&random[4..36]);
        let token = format!("sr_live_{prefix}_{secret}");
        let hash = sha256_hex(token.as_bytes());
        let now = now_ms();
        let bounded_ttl = ttl_secs.clamp(1, MAX_SCOPED_TOKEN_TTL_SECS);
        let expires = now.saturating_add(bounded_ttl.saturating_mul(1000));
        self.lock()
            .execute(
                "INSERT INTO scoped_tokens(prefix, hash, name, role, scope_kind, scope_id, created_at_ms, expires_at_ms, revoked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    prefix,
                    hash,
                    name,
                    role,
                    scope_kind,
                    scope_id,
                    now as i64,
                    expires as i64
                ],
            )
            .map_err(|e| format!("store scoped token: {e}"))?;
        Ok((token, prefix))
    }

    pub fn issue_bootstrap_token(
        &self,
        name: &str,
        role: &str,
        scope_kind: &str,
        scope_id: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), String> {
        const MAX_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 7 * 24 * 60 * 60;
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
            return Err("token name must be 1..=64 printable chars".into());
        }
        let random = random_bytes(36)?;
        let prefix = hex::encode(&random[..4]);
        let secret = hex::encode(&random[4..36]);
        let token = format!("sr_live_{prefix}_{secret}");
        let hash = sha256_hex(token.as_bytes());
        let now = now_ms();
        let bounded_ttl = ttl_secs.clamp(1, MAX_BOOTSTRAP_TOKEN_TTL_SECS);
        let expires = now.saturating_add(bounded_ttl.saturating_mul(1000));
        self.lock()
            .execute(
                "INSERT INTO scoped_tokens(prefix, hash, name, role, scope_kind, scope_id, created_at_ms, expires_at_ms, revoked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    prefix,
                    hash,
                    name,
                    role,
                    scope_kind,
                    scope_id,
                    now as i64,
                    expires as i64
                ],
            )
            .map_err(|e| format!("store bootstrap token: {e}"))?;
        Ok((token, prefix))
    }

    pub fn verify_scoped_token(&self, token: &str) -> Option<ScopedTokenInfo> {
        let mut parts = token.split('_');
        if parts.next()? != "sr" || parts.next()? != "live" {
            return None;
        }
        let prefix = parts.next()?;
        let secret = parts.next()?;
        if parts.next().is_some() || prefix.len() != 8 || secret.len() != 64 {
            return None;
        }
        let now = now_ms();
        let stored: Option<(String, String, String, String, String, String, i64)> = self
            .lock()
            .query_row(
                "SELECT prefix, hash, name, role, scope_kind, scope_id, created_at_ms FROM scoped_tokens
                 WHERE prefix=?1 AND revoked=0",
                params![prefix],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let (prefix, hash, name, role, scope_kind, scope_id, created_at_ms) = stored?;
        let candidate = sha256_hex(token.as_bytes());
        if !constant_time_eq(candidate.as_bytes(), hash.as_bytes()) {
            return None;
        }
        let expires_at_ms: i64 = self
            .lock()
            .query_row(
                "SELECT expires_at_ms FROM scoped_tokens WHERE prefix=?1",
                params![prefix],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()?;
        if (expires_at_ms as u64) <= now {
            return None;
        }
        Some(ScopedTokenInfo {
            prefix,
            name,
            role,
            scope_kind,
            scope_id,
            created_at_ms: created_at_ms as u64,
            expires_at_ms: expires_at_ms as u64,
            revoked: false,
        })
    }

    pub fn list_scoped_tokens(&self) -> Vec<ScopedTokenInfo> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT prefix, name, role, scope_kind, scope_id, created_at_ms, expires_at_ms, revoked
                 FROM scoped_tokens ORDER BY created_at_ms",
            )
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| {
            Ok(ScopedTokenInfo {
                prefix: r.get(0)?,
                name: r.get(1)?,
                role: r.get(2)?,
                scope_kind: r.get(3)?,
                scope_id: r.get(4)?,
                created_at_ms: r.get::<_, i64>(5)? as u64,
                expires_at_ms: r.get::<_, i64>(6)? as u64,
                revoked: r.get::<_, i64>(7)? != 0,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn revoke_scoped_token(&self, prefix: &str) -> bool {
        let conn = self.lock();
        let token_revoked = conn
            .execute(
                "UPDATE scoped_tokens SET revoked=1 WHERE prefix=?1",
                params![prefix],
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        let session_revoked = conn
            .execute(
                "DELETE FROM sessions WHERE actor_id=?1",
                params![format!("token:{prefix}")],
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        token_revoked || session_revoked
    }

    pub fn create_session(
        &self,
        actor_id: &str,
        role: &str,
        scope_kind: &str,
        scope_id: &str,
        ttl_secs: u64,
    ) -> Result<SessionInfo, String> {
        let raw = random_bytes(32)?;
        let token = hex::encode(raw);
        let csrf = hex::encode(random_bytes(24)?);
        let now = now_ms();
        let expires = now.saturating_add(ttl_secs.saturating_mul(1000));
        let id_hash = sha256_hex(token.as_bytes());
        self.lock()
            .execute(
                "INSERT INTO sessions(id_hash, actor_id, role, scope_kind, scope_id, csrf_token, created_at_ms, expires_at_ms, last_seen_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)",
                params![
                    id_hash,
                    actor_id,
                    role,
                    scope_kind,
                    scope_id,
                    csrf,
                    now as i64,
                    expires as i64
                ],
            )
            .map_err(|e| format!("store session: {e}"))?;
        Ok(SessionInfo {
            session_id: token,
            actor_id: actor_id.to_string(),
            role: role.to_string(),
            scope_kind: scope_kind.to_string(),
            scope_id: scope_id.to_string(),
            csrf_token: csrf,
            created_at_ms: now,
            expires_at_ms: expires,
            last_seen_at_ms: now,
        })
    }

    pub fn get_session(&self, session_token: &str) -> Option<SessionInfo> {
        self.get_session_at(session_token, now_ms())
    }

    pub fn get_session_at(&self, session_token: &str, now: u64) -> Option<SessionInfo> {
        let id_hash = sha256_hex(session_token.as_bytes());
        let conn = self.lock();
        type SessionRow = (String, String, String, String, String, i64, i64, i64);
        let row: Option<SessionRow> = conn
            .query_row(
                "SELECT actor_id, role, scope_kind, scope_id, csrf_token, created_at_ms, expires_at_ms, last_seen_at_ms
                 FROM sessions WHERE id_hash=?1",
                params![id_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let (
            actor_id,
            role,
            scope_kind,
            scope_id,
            csrf_token,
            created_at_ms,
            expires_at_ms,
            last_seen_at_ms,
        ) = row?;
        let created = created_at_ms as u64;
        let last_seen = if last_seen_at_ms <= 0 {
            created
        } else {
            last_seen_at_ms as u64
        };
        let idle_deadline = last_seen.saturating_add(SESSION_IDLE_TTL_SECS.saturating_mul(1000));
        if (expires_at_ms as u64) <= now || idle_deadline <= now {
            let _ = conn.execute("DELETE FROM sessions WHERE id_hash=?1", params![id_hash]);
            return None;
        }
        let _ = conn.execute(
            "UPDATE sessions SET last_seen_at_ms=?2 WHERE id_hash=?1",
            params![id_hash, now as i64],
        );
        Some(SessionInfo {
            session_id: session_token.to_string(),
            actor_id,
            role,
            scope_kind,
            scope_id,
            csrf_token,
            created_at_ms: created,
            expires_at_ms: expires_at_ms as u64,
            last_seen_at_ms: now,
        })
    }

    pub fn delete_session(&self, session_token: &str) -> bool {
        let id_hash = sha256_hex(session_token.as_bytes());
        self.lock()
            .execute("DELETE FROM sessions WHERE id_hash=?1", params![id_hash])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_step_up_ticket(
        &self,
        session_id: &str,
        actor_id: &str,
        action_kind: &str,
        target_fingerprint: &str,
        expected_revision: Option<u64>,
        ttl_secs: u64,
    ) -> Result<String, String> {
        let token = hex::encode(random_bytes(32)?);
        let hash = sha256_hex(token.as_bytes());
        let now = now_ms();
        let bounded_ttl = ttl_secs.clamp(1, MAX_STEP_UP_TTL_SECS);
        let expires = now.saturating_add(bounded_ttl.saturating_mul(1000));
        self.lock()
            .execute(
                "INSERT INTO step_up_tickets(token_hash, session_id, actor_id, action_kind, target_fingerprint, expected_revision, issued_at_ms, expires_at_ms, used)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    hash,
                    session_id,
                    actor_id,
                    action_kind,
                    target_fingerprint,
                    expected_revision.map(|r| r as i64),
                    now as i64,
                    expires as i64
                ],
            )
            .map_err(|e| format!("store step-up ticket: {e}"))?;
        Ok(token)
    }

    pub fn expire_step_up_ticket(&self, token: &str) -> bool {
        let hash = sha256_hex(token.as_bytes());
        self.lock()
            .execute(
                "UPDATE step_up_tickets SET expires_at_ms=0 WHERE token_hash=?1",
                params![hash],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn consume_step_up_ticket(
        &self,
        token: &str,
        session_id: &str,
        actor_id: &str,
        action_kind: &str,
        target_fingerprint: &str,
        expected_revision: Option<u64>,
    ) -> Result<StepUpTicket, StepUpFailure> {
        let hash = sha256_hex(token.as_bytes());
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT session_id, actor_id, action_kind, target_fingerprint, expected_revision,
                        issued_at_ms, expires_at_ms, used FROM step_up_tickets WHERE token_hash=?1",
                params![hash],
                |r| {
                    Ok((
                        StepUpTicket {
                            session_id: r.get(0)?,
                            actor_id: r.get(1)?,
                            action_kind: r.get(2)?,
                            target_fingerprint: r.get(3)?,
                            expected_revision: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                            issued_at_ms: r.get::<_, i64>(5)? as u64,
                            expires_at_ms: r.get::<_, i64>(6)? as u64,
                        },
                        r.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((ticket, used)) = row else {
            return Err(StepUpFailure::Invalid);
        };
        if used != 0 {
            return Err(StepUpFailure::AlreadyUsed);
        }
        if ticket.expires_at_ms <= now_ms() {
            return Err(StepUpFailure::Expired);
        }
        if ticket.session_id != session_id
            || ticket.actor_id != actor_id
            || ticket.action_kind != action_kind
            || ticket.target_fingerprint != target_fingerprint
            || ticket.expected_revision != expected_revision
        {
            return Err(StepUpFailure::Mismatch);
        }
        let changed = conn
            .execute(
                "UPDATE step_up_tickets SET used=1 WHERE token_hash=?1 AND used=0",
                params![hash],
            )
            .map_err(|_| StepUpFailure::Invalid)?;
        if changed != 1 {
            return Err(StepUpFailure::AlreadyUsed);
        }
        Ok(ticket)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_evidence_with_id(
        &self,
        id: &str,
        kind: &str,
        server_id: Option<&str>,
        sha256: &str,
        media_type: &str,
        body: &[u8],
        created_at_ms: u64,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO evidence(id, kind, server_id, sha256, size_bytes, media_type, body, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    kind,
                    server_id,
                    sha256,
                    body.len() as i64,
                    media_type,
                    body,
                    created_at_ms as i64
                ],
            )
            .map_err(|e| format!("store evidence: {e}"))?;
        Ok(())
    }

    pub fn get_evidence(&self, id: &str) -> Option<EvidenceRecord> {
        self.lock()
            .query_row(
                "SELECT id, kind, server_id, sha256, size_bytes, media_type, body, created_at_ms
                 FROM evidence WHERE id=?1",
                params![id],
                |r| {
                    Ok(EvidenceRecord {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        server_id: r.get(2)?,
                        sha256: r.get(3)?,
                        size_bytes: r.get::<_, i64>(4)? as u64,
                        media_type: r.get(5)?,
                        body: r.get(6)?,
                        created_at_ms: r.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn verify_evidence(&self, id: &str) -> Result<EvidenceRecord, String> {
        let record = self
            .get_evidence(id)
            .ok_or_else(|| format!("evidence {id} not found"))?;
        if sha256_hex(&record.body) != record.sha256 {
            return Err(format!("evidence {id} hash mismatch"));
        }
        Ok(record)
    }

    pub fn mark_seeded(&self, key: &str) -> bool {
        let conn = self.lock();
        let existing: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten();
        if existing.is_some() {
            return false;
        }
        let _ = conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, '1')",
            params![key],
        );
        true
    }

    pub fn upsert_snapshot(
        &self,
        panel_id: &str,
        plugin_id: &str,
        node_id: Option<&str>,
        server_id: Option<&str>,
        json: &str,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO panel_snapshots(panel_id, plugin_id, node_id, server_id, json, received_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(panel_id) DO UPDATE SET plugin_id=excluded.plugin_id, node_id=excluded.node_id,
                   server_id=excluded.server_id, json=excluded.json, received_at_ms=excluded.received_at_ms",
                params![panel_id, plugin_id, node_id, server_id, json, now_ms() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("upsert snapshot: {e}"))
    }

    pub fn list_snapshots(&self) -> Vec<SnapshotRow> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT panel_id, plugin_id, node_id, server_id, json, received_at_ms FROM panel_snapshots ORDER BY panel_id")
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| {
            Ok(SnapshotRow {
                panel_id: r.get(0)?,
                plugin_id: r.get(1)?,
                node_id: r.get(2)?,
                server_id: r.get(3)?,
                json: r.get(4)?,
                received_at_ms: r.get::<_, i64>(5)? as u64,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn get_snapshot(&self, panel_id: &str) -> Option<SnapshotRow> {
        self.lock()
            .query_row(
                "SELECT panel_id, plugin_id, node_id, server_id, json, received_at_ms FROM panel_snapshots WHERE panel_id=?1",
                params![panel_id],
                |r| {
                    Ok(SnapshotRow {
                        panel_id: r.get(0)?,
                        plugin_id: r.get(1)?,
                        node_id: r.get(2)?,
                        server_id: r.get(3)?,
                        json: r.get(4)?,
                        received_at_ms: r.get::<_, i64>(5)? as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn upsert_plugin_snapshot(
        &self,
        server_id: &str,
        plugin_id: &str,
        json: &str,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO plugin_snapshots(server_id, plugin_id, json, received_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(server_id, plugin_id) DO UPDATE SET json=excluded.json,
                   received_at_ms=excluded.received_at_ms",
                params![server_id, plugin_id, json, now_ms() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("upsert plugin snapshot: {e}"))
    }

    pub fn list_plugin_snapshots(&self, server_id: &str) -> Vec<PluginSnapshotRow> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT server_id, plugin_id, json, received_at_ms FROM plugin_snapshots WHERE server_id=?1 ORDER BY plugin_id")
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![server_id], |r| {
            Ok(PluginSnapshotRow {
                server_id: r.get(0)?,
                plugin_id: r.get(1)?,
                json: r.get(2)?,
                received_at_ms: r.get::<_, i64>(3)? as u64,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn get_plugin_snapshot(
        &self,
        server_id: &str,
        plugin_id: &str,
    ) -> Option<PluginSnapshotRow> {
        self.lock()
            .query_row(
                "SELECT server_id, plugin_id, json, received_at_ms FROM plugin_snapshots WHERE server_id=?1 AND plugin_id=?2",
                params![server_id, plugin_id],
                |r| {
                    Ok(PluginSnapshotRow {
                        server_id: r.get(0)?,
                        plugin_id: r.get(1)?,
                        json: r.get(2)?,
                        received_at_ms: r.get::<_, i64>(3)? as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn append_log(&self, server_id: &str, level: &str, source: &str, message: &str) -> u64 {
        let conn = self.lock();
        let next: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM log_lines WHERE server_id=?1",
                params![server_id],
                |r| r.get(0),
            )
            .unwrap_or(1);
        let msg: String = message
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .take(2048)
            .collect();
        let _ = conn.execute(
            "INSERT INTO log_lines(server_id, seq, ts_ms, level, source, message) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![server_id, next, now_ms() as i64, level, source, msg],
        );
        let _ = conn.execute(
            "DELETE FROM log_lines WHERE server_id=?1 AND seq <= ?2",
            params![server_id, next - MAX_LOG_BACKLOG_PER_SERVER],
        );
        next as u64
    }

    pub fn logs_after(&self, server_id: &str, after_seq: u64, limit: usize) -> Vec<LogRecord> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT server_id, seq, ts_ms, level, source, message FROM log_lines
                 WHERE server_id=?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
            )
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![server_id, after_seq as i64, limit as i64], |r| {
            Ok(LogRecord {
                server_id: r.get(0)?,
                seq: r.get::<_, i64>(1)? as u64,
                ts_ms: r.get::<_, i64>(2)? as u64,
                level: r.get(3)?,
                source: r.get(4)?,
                message: r.get(5)?,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn log_count(&self, server_id: &str) -> u64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM log_lines WHERE server_id=?1",
                params![server_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        actor: &str,
        action_kind: &str,
        summary: &str,
        target: Option<&str>,
        before_sha256: Option<&str>,
        after_sha256: Option<&str>,
        payload: &str,
    ) -> AuditRecord {
        self.append_audit_at(
            now_ms(),
            actor,
            action_kind,
            summary,
            target,
            before_sha256,
            after_sha256,
            payload,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit_at(
        &self,
        ts_ms: u64,
        actor: &str,
        action_kind: &str,
        summary: &str,
        target: Option<&str>,
        before_sha256: Option<&str>,
        after_sha256: Option<&str>,
        payload: &str,
    ) -> AuditRecord {
        let conn = self.lock();
        let (prev_hash, prev_seq): (String, i64) = conn
            .query_row(
                "SELECT hash, seq FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or_else(|| ("0".repeat(64), 0));
        let event_id = make_uuidv7(ts_ms);
        let canonical = format!(
            "{prev_hash}|{event_id}|{ts_ms}|{actor}|{action_kind}|{summary}|{}|{}|{}|{payload}",
            target.unwrap_or(""),
            before_sha256.unwrap_or(""),
            after_sha256.unwrap_or(""),
        );
        let hash = sha256_hex(canonical.as_bytes());
        let seq = prev_seq + 1;
        let _ = conn.execute(
            "INSERT INTO audit_events(seq, event_id, ts_ms, actor, action_kind, summary, target,
                before_sha256, after_sha256, prev_hash, hash, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                seq,
                event_id,
                ts_ms as i64,
                actor,
                action_kind,
                summary,
                target,
                before_sha256,
                after_sha256,
                prev_hash,
                hash,
                payload
            ],
        );
        AuditRecord {
            seq,
            event_id,
            ts_ms,
            actor: actor.to_string(),
            action_kind: action_kind.to_string(),
            summary: summary.to_string(),
            target: target.map(str::to_string),
            before_sha256: before_sha256.map(str::to_string),
            after_sha256: after_sha256.map(str::to_string),
            prev_hash,
            hash,
            payload: payload.to_string(),
        }
    }

    pub fn list_audit(&self, limit: usize, since_ms: Option<u64>) -> Vec<AuditRecord> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT seq, event_id, ts_ms, actor, action_kind, summary, target, before_sha256,
                        after_sha256, prev_hash, hash, payload
                 FROM audit_events WHERE (?1 IS NULL OR ts_ms >= ?1) ORDER BY seq DESC LIMIT ?2",
            )
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map(
            params![since_ms.map(|v| v as i64), limit as i64],
            map_audit_row,
        );
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn get_audit(&self, event_id: &str) -> Option<AuditRecord> {
        self.lock()
            .query_row(
                "SELECT seq, event_id, ts_ms, actor, action_kind, summary, target, before_sha256,
                        after_sha256, prev_hash, hash, payload
                 FROM audit_events WHERE event_id=?1",
                params![event_id],
                map_audit_row,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn audit_count(&self) -> usize {
        self.lock()
            .query_row("SELECT COUNT(*) FROM audit_events", [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|n| n as usize)
            .unwrap_or(0)
    }

    /// Verify the hash chain over all events; returns verified count.
    pub fn verify_audit_chain(&self) -> Result<usize, String> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT seq, event_id, ts_ms, actor, action_kind, summary, target, before_sha256,
                        after_sha256, prev_hash, hash, payload FROM audit_events ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], map_audit_row)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let mut prev = "0".repeat(64);
        for (i, ev) in rows.iter().enumerate() {
            if ev.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", ev.seq));
            }
            let canonical = format!(
                "{prev}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                ev.event_id,
                ev.ts_ms,
                ev.actor,
                ev.action_kind,
                ev.summary,
                ev.target.as_deref().unwrap_or(""),
                ev.before_sha256.as_deref().unwrap_or(""),
                ev.after_sha256.as_deref().unwrap_or(""),
                ev.payload
            );
            let expected = sha256_hex(canonical.as_bytes());
            if expected != ev.hash {
                return Err(format!("audit hash mismatch at seq {}", ev.seq));
            }
            prev = ev.hash.clone();
            if ev.seq != (i as i64) + 1 {
                return Err(format!("audit sequence gap at seq {}", ev.seq));
            }
        }
        Ok(rows.len())
    }

    pub fn audit_record_count(&self) -> usize {
        self.audit_count()
    }

    pub fn enroll_node_agent(
        &self,
        node_id: &str,
        label: &str,
    ) -> Result<(NodeAgentRecord, String), String> {
        let node_id = node_id.trim();
        if node_id.is_empty()
            || node_id.len() > 64
            || !node_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err("invalid node_id".into());
        }
        if label.len() > 128 || label.chars().any(|c| c.is_control()) {
            return Err("invalid node label".into());
        }
        let secret = format!("nsec_{}", hex::encode(random_bytes(32)?));
        let now = now_ms();
        let addr = node_id.to_string();
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM node_agents WHERE node_id=?1 AND status='revoked'",
            params![addr],
        )
        .map_err(|e| e.to_string())?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT status FROM node_agents WHERE node_id=?1",
                params![addr],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_some() {
            return Err("node agent already enrolled".into());
        }
        tx.execute(
            "INSERT INTO node_agents(node_id, label, secret, status, created_at_ms, revoked_at_ms, last_seen_ms)
             VALUES (?1, ?2, ?3, 'active', ?4, NULL, NULL)",
            params![addr, label, secret, now as i64],
        )
        .map_err(|e| format!("enroll node: {e}"))?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((
            NodeAgentRecord {
                node_id: node_id.to_string(),
                label: label.to_string(),
                secret: secret.clone(),
                status: "active".into(),
                created_at_ms: now,
                revoked_at_ms: None,
                last_seen_ms: None,
            },
            secret,
        ))
    }

    pub fn revoke_node_agent(&self, node_id: &str) -> bool {
        let now = now_ms() as i64;
        self.lock()
            .execute(
                "UPDATE node_agents SET status='revoked', revoked_at_ms=?2 WHERE node_id=?1 AND status!='revoked'",
                params![node_id, now],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn get_node_agent(&self, node_id: &str) -> Option<NodeAgentRecord> {
        self.lock()
            .query_row(
                "SELECT node_id, label, secret, status, created_at_ms, revoked_at_ms, last_seen_ms
                 FROM node_agents WHERE node_id=?1",
                params![node_id],
                map_node_agent_row,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_node_agents(&self) -> Vec<NodeAgentRecord> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT node_id, label, secret, status, created_at_ms, revoked_at_ms, last_seen_ms
                 FROM node_agents ORDER BY node_id",
            )
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], map_node_agent_row);
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn put_node_heartbeat(
        &self,
        node_id: &str,
        payload: &str,
        received_at_ms: u64,
        last_seen_ms: u64,
    ) -> Result<(), String> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO node_heartbeats(node_id, payload, received_at_ms, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET payload=excluded.payload,
                received_at_ms=excluded.received_at_ms, last_seen_ms=excluded.last_seen_ms",
            params![node_id, payload, received_at_ms as i64, last_seen_ms as i64],
        )
        .map_err(|e| format!("store heartbeat: {e}"))?;
        tx.execute(
            "UPDATE node_agents SET last_seen_ms=?2 WHERE node_id=?1",
            params![node_id, last_seen_ms as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_node_heartbeat(&self, node_id: &str) -> Option<StoredHeartbeat> {
        self.lock()
            .query_row(
                "SELECT node_id, payload, received_at_ms, last_seen_ms
                 FROM node_heartbeats WHERE node_id=?1",
                params![node_id],
                |r| {
                    Ok(StoredHeartbeat {
                        node_id: r.get(0)?,
                        payload: r.get(1)?,
                        received_at_ms: r.get::<_, i64>(2)? as u64,
                        last_seen_ms: r.get::<_, i64>(3)? as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_node_heartbeats(&self) -> Vec<StoredHeartbeat> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT node_id, payload, received_at_ms, last_seen_ms
                 FROM node_heartbeats ORDER BY node_id",
            )
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| {
            Ok(StoredHeartbeat {
                node_id: r.get(0)?,
                payload: r.get(1)?,
                received_at_ms: r.get::<_, i64>(2)? as u64,
                last_seen_ms: r.get::<_, i64>(3)? as u64,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn put_proxy(&self, proxy_id: &str, state: &str, revision: u64) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO proxies(proxy_id, state, revision, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(proxy_id) DO UPDATE SET state=excluded.state,
                    revision=excluded.revision, updated_at_ms=excluded.updated_at_ms",
                params![proxy_id, state, revision as i64, now_ms() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("store proxy: {e}"))
    }

    pub fn get_proxy(&self, proxy_id: &str) -> Option<(String, u64)> {
        self.lock()
            .query_row(
                "SELECT state, revision FROM proxies WHERE proxy_id=?1",
                params![proxy_id],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_proxies(&self) -> Vec<(String, u64)> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT state, revision FROM proxies ORDER BY proxy_id")
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)));
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn put_rolling_restart(
        &self,
        run_id: &str,
        state: &str,
        revision: u64,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO rolling_restarts(run_id, state, revision, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(run_id) DO UPDATE SET state=excluded.state,
                    revision=excluded.revision, updated_at_ms=excluded.updated_at_ms",
                params![run_id, state, revision as i64, now_ms() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("store rolling restart: {e}"))
    }

    pub fn list_rolling_restarts(&self) -> Vec<(String, u64)> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT state, revision FROM rolling_restarts ORDER BY updated_at_ms DESC")
            .ok();
        let Some(stmt) = stmt.as_mut() else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)));
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }
}

fn map_node_agent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<NodeAgentRecord> {
    Ok(NodeAgentRecord {
        node_id: r.get(0)?,
        label: r.get(1)?,
        secret: r.get(2)?,
        status: r.get(3)?,
        created_at_ms: r.get::<_, i64>(4)? as u64,
        revoked_at_ms: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        last_seen_ms: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
    })
}

fn map_audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRecord> {
    Ok(AuditRecord {
        seq: r.get(0)?,
        event_id: r.get(1)?,
        ts_ms: r.get::<_, i64>(2)? as u64,
        actor: r.get(3)?,
        action_kind: r.get(4)?,
        summary: r.get(5)?,
        target: r.get(6)?,
        before_sha256: r.get(7)?,
        after_sha256: r.get(8)?,
        prev_hash: r.get(9)?,
        hash: r.get(10)?,
        payload: r.get(11)?,
    })
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
