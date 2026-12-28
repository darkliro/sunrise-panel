//! Embedded SQLite WAL store for durable read-only panel data.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_LOG_BACKLOG_PER_SERVER: i64 = 2000;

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
    use std::io::Read;
    let mut buf = vec![0u8; n];
    let mut f =
        std::fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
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

pub struct Store {
    conn: Mutex<Connection>,
    path: String,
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
             CREATE TABLE IF NOT EXISTS audit_events(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
                ts_ms INTEGER NOT NULL, actor TEXT NOT NULL, action_kind TEXT NOT NULL,
                summary TEXT NOT NULL, target TEXT, before_sha256 TEXT, after_sha256 TEXT,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL, payload TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS log_lines(
                server_id TEXT NOT NULL, seq INTEGER NOT NULL, ts_ms INTEGER NOT NULL,
                level TEXT NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL,
                PRIMARY KEY(server_id, seq));",
        )
        .map_err(|e| format!("migrate sqlite: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.display().to_string(),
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
