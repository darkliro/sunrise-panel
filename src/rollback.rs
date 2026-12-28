//! Two-phase preview tokens for bulk rollbacks and backup restores.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::{AuditRecord, sha256_hex};

pub const PREVIEW_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    Rollback,
    BackupRestore,
}

impl PreviewKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rollback => "rollback",
            Self::BackupRestore => "backup_restore",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreviewRequest {
    Rollback {
        server_id: String,
        target_event_id: String,
    },
    BackupRestore {
        server_id: String,
        backup_id: String,
    },
}

impl PreviewRequest {
    pub fn kind(&self) -> PreviewKind {
        match self {
            Self::Rollback { .. } => PreviewKind::Rollback,
            Self::BackupRestore { .. } => PreviewKind::BackupRestore,
        }
    }

    pub fn server_id(&self) -> &str {
        match self {
            Self::Rollback { server_id, .. } | Self::BackupRestore { server_id, .. } => server_id,
        }
    }

    pub fn target_id(&self) -> &str {
        match self {
            Self::Rollback {
                target_event_id, ..
            } => target_event_id,
            Self::BackupRestore { backup_id, .. } => backup_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewToken {
    pub preview_id: String,
    pub kind: PreviewKind,
    pub server_id: String,
    pub target_id: String,
    pub affected_count: u64,
    pub expected_revision: u64,
    pub preview_sha256: String,
    pub state_fingerprint: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub plan: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewResponse {
    pub preview_id: String,
    pub kind: PreviewKind,
    pub server_id: String,
    pub target_id: String,
    pub affected_count: u64,
    pub expected_revision: u64,
    pub preview_sha256: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub diff: Vec<crate::wire::DiffOp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackPlanEntry {
    pub event_id: String,
    pub action_kind: String,
    pub summary: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackState {
    pub server_id: String,
    pub revision: u64,
    pub applied_rollbacks: Vec<String>,
    pub content_sha256: String,
}

impl RollbackState {
    pub fn initial(server_id: &str) -> Self {
        let content_sha256 = sha256_hex(format!("rollback-state:{server_id}:1").as_bytes());
        Self {
            server_id: server_id.to_string(),
            revision: 1,
            applied_rollbacks: Vec::new(),
            content_sha256,
        }
    }
}

pub fn build_rollback_plan(
    events: &[AuditRecord],
    server_id: &str,
    target_event_id: &str,
) -> Result<(Vec<RollbackPlanEntry>, String), String> {
    let target = events
        .iter()
        .find(|e| e.event_id == target_event_id)
        .ok_or_else(|| "target audit entry not found".to_string())?;
    let server_marker = format!("server:{server_id}");
    let matches_server = |e: &AuditRecord| {
        e.target.as_deref() == Some(server_marker.as_str()) || e.payload.contains(server_id)
    };
    if !matches_server(target) {
        return Err("audit entry does not belong to this server".into());
    }
    let mut entries: Vec<RollbackPlanEntry> = events
        .iter()
        .filter(|e| matches_server(e) && e.ts_ms <= target.ts_ms)
        .map(|e| RollbackPlanEntry {
            event_id: e.event_id.clone(),
            action_kind: e.action_kind.clone(),
            summary: e.summary.clone(),
            ts_ms: e.ts_ms,
        })
        .collect();
    entries.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then(a.event_id.cmp(&b.event_id)));
    if entries.is_empty() {
        return Err("no rollback-eligible entries found".into());
    }
    let plan_json = serde_json::to_string(&entries).unwrap_or_default();
    Ok((entries, plan_json))
}

pub fn rollback_diff(entries: &[RollbackPlanEntry], server_id: &str) -> Vec<crate::wire::DiffOp> {
    entries
        .iter()
        .map(|e| crate::wire::DiffOp {
            path: format!("/servers/{server_id}/audit/{}", e.event_id),
            op: crate::wire::DiffOpKind::Replace,
            before: Some(format!("{}: {}", e.action_kind, e.summary)),
            after: Some("reverted".into()),
            redacted: false,
        })
        .collect()
}

pub fn backup_diff(
    backup_id: &str,
    manifest_sha256: &str,
    status_before: &str,
) -> Vec<crate::wire::DiffOp> {
    vec![
        crate::wire::DiffOp {
            path: format!("/backups/{backup_id}/status"),
            op: crate::wire::DiffOpKind::Replace,
            before: Some(status_before.to_string()),
            after: Some("restored".into()),
            redacted: false,
        },
        crate::wire::DiffOp {
            path: format!("/backups/{backup_id}/manifest_sha256"),
            op: crate::wire::DiffOpKind::Replace,
            before: Some(manifest_sha256.to_string()),
            after: Some(manifest_sha256.to_string()),
            redacted: false,
        },
    ]
}

pub fn compute_preview_hash(
    kind: PreviewKind,
    server_id: &str,
    target_id: &str,
    affected_count: u64,
    expected_revision: u64,
    state_fingerprint: &str,
    plan: &Value,
) -> String {
    let canonical = json!({
        "kind": kind,
        "server_id": server_id,
        "target_id": target_id,
        "affected_count": affected_count,
        "expected_revision": expected_revision,
        "state_fingerprint": state_fingerprint,
        "plan": plan,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

pub fn apply_rollback_state(
    current: &RollbackState,
    target_event_id: &str,
    plan_json: &str,
    now: u64,
) -> RollbackState {
    let new_revision = current.revision + 1;
    let mut applied = current.applied_rollbacks.clone();
    applied.push(target_event_id.to_string());
    let content_sha256 = sha256_hex(
        format!(
            "{}|{}|{}|{}",
            current.content_sha256, new_revision, target_event_id, plan_json
        )
        .as_bytes(),
    );
    let _ = now;
    RollbackState {
        server_id: current.server_id.clone(),
        revision: new_revision,
        applied_rollbacks: applied,
        content_sha256,
    }
}

pub fn preview_error(
    status: u16,
    code: crate::wire::ErrorCode,
    msg: &str,
) -> (u16, crate::wire::ErrorCode, String) {
    (status, code, msg.to_string())
}
