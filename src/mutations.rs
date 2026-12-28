//! E1b versioned mutations, optimistic concurrency, idempotency, and audit.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::Principal;
use crate::rbac::{
    self, ActorAssertion, AssertionExpectation, Authorization, PluginActionClaim, ReplayCache,
    TargetScope,
};
use crate::state::AppState;
use crate::store::{
    AuditRecord, StepUpFailure, Store, make_uuidv7, now_ms, random_bytes, sha256_hex,
};
use crate::wire::{
    ActionInput, ActionKind, ActionOutcome, ActionRequest, ActionTarget, AnnouncementScope,
    ContainerRef, CronActionKind, DangerLevel, ErrorCode, LifecycleOp, MAX_NBT_BYTES_PER_STACK,
    MAX_SLOT_EDITS_PER_ACTION, ModerationOp, NbtView, NewItemStack, PanelActionResult, RefreshHint,
    SlotExpectation, WireError, clean_text,
};

pub const IDEMPOTENCY_TTL_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct ContainerState {
    pub revision: u64,
    pub capacity: u16,
    pub slots: Vec<Option<crate::wire::ItemStack>>,
}

impl ContainerState {
    pub fn new(capacity: u16, revision: u64) -> Self {
        Self {
            revision,
            capacity,
            slots: vec![None; capacity as usize],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleState {
    pub server_id: String,
    pub status: String,
    pub last_op: String,
    pub revision: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountdownBroadcast {
    pub seq: u64,
    pub server_id: String,
    pub op: String,
    pub countdown_secs: u16,
    pub message: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJob {
    pub job_id: String,
    pub server_id: String,
    pub name: String,
    pub schedule: String,
    pub action: CronActionKind,
    pub enabled: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub last_run_ms: Option<u64>,
    pub next_run_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub backup_id: String,
    pub server_id: String,
    pub label: Option<String>,
    pub manifest_sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    pub status: String,
    pub restored_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Punishment {
    pub id: String,
    pub server_id: String,
    pub player_id: String,
    pub op: String,
    pub duration_secs: Option<u32>,
    pub expires_at_ms: Option<u64>,
    pub reason: String,
    pub actor_id: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnouncementRecord {
    pub id: String,
    pub scope: String,
    pub message: String,
    pub message_sha256: String,
    pub actor_id: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CachedOutcome {
    request_hash: String,
    expires_at_ms: u64,
    status: u16,
    body: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct MutationError {
    status: u16,
    code: ErrorCode,
    message: String,
    current_revision: Option<u64>,
}

impl MutationError {
    fn new(status: u16, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            current_revision: None,
        }
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, ErrorCode::InvalidInput, message)
    }
    fn stale(current: u64) -> Self {
        Self {
            status: 409,
            code: ErrorCode::StaleRevision,
            message: "revision is stale; reload and retry".into(),
            current_revision: Some(current),
        }
    }
}

enum StateMutation {
    SetContainer { key: String, state: ContainerState },
    SetRevision { key: String, revision: u64 },
    PutCron { job: CronJob },
    RemoveCron { job_id: String },
    PutBackup { backup: BackupRecord },
    RemoveBackup { backup_id: String },
    PushBroadcast { broadcast: CountdownBroadcast },
    PushAnnouncement { record: AnnouncementRecord },
    PushPunishment { punishment: Punishment },
    SetLifecycle { state: LifecycleState },
}

struct PreparedAction {
    before_sha: String,
    after_sha: String,
    new_revision: u64,
    result: serde_json::Value,
    mutations: Vec<StateMutation>,
    diff_before: String,
    diff_after: String,
}

pub struct MutationEngine {
    containers: HashMap<String, ContainerState>,
    revisions: HashMap<String, u64>,
    idempotency: HashMap<(String, String), CachedOutcome>,
    lifecycle: HashMap<String, LifecycleState>,
    broadcasts: Vec<CountdownBroadcast>,
    cron_jobs: HashMap<String, CronJob>,
    backups: HashMap<String, BackupRecord>,
    punishments: Vec<Punishment>,
    announcements: Vec<AnnouncementRecord>,
    assertion_secret: Vec<u8>,
    assertion_replay: ReplayCache,
    pub policy_version: u64,
}

impl Default for MutationEngine {
    fn default() -> Self {
        let secret = random_bytes(32).unwrap_or_else(|_| vec![0x42; 32]);
        Self {
            containers: HashMap::new(),
            revisions: HashMap::new(),
            idempotency: HashMap::new(),
            lifecycle: HashMap::new(),
            broadcasts: Vec::new(),
            cron_jobs: HashMap::new(),
            backups: HashMap::new(),
            punishments: Vec::new(),
            announcements: Vec::new(),
            assertion_secret: secret,
            assertion_replay: ReplayCache::new(),
            policy_version: rbac::PANEL_POLICY_VERSION,
        }
    }
}

pub struct MutationHttpOutcome {
    pub status: u16,
    pub body: serde_json::Value,
}

impl MutationHttpOutcome {
    pub fn into_response_parts(self) -> (u16, serde_json::Value) {
        (self.status, self.body)
    }
}

pub fn container_key(server_id: &str, container: &ContainerRef) -> String {
    format!(
        "{server_id}:{}",
        serde_json::to_string(container).unwrap_or_default()
    )
}

fn container_capacity(container: &ContainerRef) -> u16 {
    match container {
        ContainerRef::PlayerInventory { .. } => 41,
        ContainerRef::PlayerEnderChest { .. } => 27,
        ContainerRef::PlayerArmor { .. } => 4,
        ContainerRef::BlockContainer { .. } => 54,
        ContainerRef::ModdedCustom { capacity, .. } => *capacity,
    }
}

pub fn action_kind_name(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::InventorySlotEdit => "inventory_slot_edit",
        ActionKind::ServerLifecycle => "server_lifecycle",
        ActionKind::ConsoleCommand => "console_command",
        ActionKind::ModerationWarn => "moderation_warn",
        ActionKind::ModerationKick => "moderation_kick",
        ActionKind::ModerationMute => "moderation_mute",
        ActionKind::ModerationTempban => "moderation_tempban",
        ActionKind::ModerationBan => "moderation_ban",
        ActionKind::ModerationUnban => "moderation_unban",
        ActionKind::AnnouncementSend => "announcement_send",
        ActionKind::FileWrite => "file_write",
        ActionKind::FileDelete => "file_delete",
        ActionKind::FileRename => "file_rename",
        ActionKind::FileUploadCommit => "file_upload_commit",
        ActionKind::BackupCreate => "backup_create",
        ActionKind::BackupRestore => "backup_restore",
        ActionKind::BackupDelete => "backup_delete",
        ActionKind::CronUpsert => "cron_upsert",
        ActionKind::CronDelete => "cron_delete",
        ActionKind::CronRunNow => "cron_run_now",
        ActionKind::RollbackExecute => "rollback_execute",
        ActionKind::ConfigApply => "config_apply",
        ActionKind::ConfigUndo => "config_undo",
        ActionKind::PermissionTreeApply => "permission_tree_apply",
        ActionKind::ProxyBackendAdd => "proxy_backend_add",
        ActionKind::ProxyBackendDrain => "proxy_backend_drain",
        ActionKind::ProxyBackendUndrain => "proxy_backend_undrain",
        ActionKind::ProxyBackendRemove => "proxy_backend_remove",
        ActionKind::ProxyTransferPlayer => "proxy_transfer_player",
        ActionKind::ProxyMaintenanceSet => "proxy_maintenance_set",
        ActionKind::ProxyMotdSet => "proxy_motd_set",
        ActionKind::ProxyForcedHostsSet => "proxy_forced_hosts_set",
        ActionKind::ProxyCapSet => "proxy_cap_set",
        ActionKind::RollingRestartStart => "rolling_restart_start",
        ActionKind::RollingRestartPause => "rolling_restart_pause",
        ActionKind::RollingRestartAbort => "rolling_restart_abort",
        ActionKind::RollingRestartResume => "rolling_restart_resume",
        ActionKind::ReportClaim => "report_claim",
        ActionKind::ReportClose => "report_close",
        ActionKind::ReportEscalate => "report_escalate",
        ActionKind::ReportComment => "report_comment",
        ActionKind::AnticheatDecision => "anticheat_decision",
        ActionKind::EconomyCaseCreate => "economy_case_create",
        ActionKind::EconomyCaseUpdate => "economy_case_update",
        ActionKind::PlayerIpUnmask => "player_ip_unmask",
        ActionKind::AppealDecide => "appeal_decide",
        ActionKind::LiveOpsSchedule => "liveops_schedule",
        ActionKind::LiveOpsCancel => "liveops_cancel",
        ActionKind::StaffHandoverWrite => "staff_handover_write",
    }
}

pub fn action_fingerprint(request: &ActionRequest) -> String {
    let canonical = json!({
        "kind": request.kind,
        "target": request.target,
        "expected_revision": request.expected_revision,
        "input": request.input,
        "reason": request.reason,
        "panel_id": request.panel_id,
        "action_id": request.action_id,
    });
    sha256_hex(
        serde_json::to_string(&canonical)
            .unwrap_or_default()
            .as_bytes(),
    )
}

fn fingerprint_target_label(request: &ActionRequest) -> String {
    serde_json::to_string(&request.target).unwrap_or_default()
}

fn request_hash(request: &ActionRequest) -> String {
    sha256_hex(&serde_json::to_vec(request).unwrap_or_default())
}

fn idempotency_key_valid(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn validate_reason(reason: Option<&str>, required: bool) -> Result<Option<String>, MutationError> {
    let trimmed = reason.map(str::trim).filter(|r| !r.is_empty());
    let Some(r) = trimmed else {
        if required {
            return Err(MutationError::new(
                400,
                ErrorCode::ReasonRequired,
                "a non-empty reason is required for this action",
            ));
        }
        return Ok(None);
    };
    if r.chars().count() > 512 || r.chars().any(|c| c.is_control()) {
        return Err(MutationError::new(
            400,
            ErrorCode::ReasonRequired,
            "reason must be <=512 chars and contain no control characters",
        ));
    }
    Ok(Some(r.to_string()))
}

pub fn validate_schedule(schedule: &str) -> Result<(), MutationError> {
    let s = schedule.trim();
    if s.is_empty() || s.len() > 128 || s.chars().any(|c| c.is_control()) {
        return Err(MutationError::invalid("invalid cron schedule"));
    }
    if let Some(rest) = s.strip_prefix("@every ") {
        let rest = rest.trim();
        let (num, unit) = rest.split_at(
            rest.find(|c: char| !c.is_ascii_digit())
                .ok_or_else(|| MutationError::invalid("invalid @every interval"))?,
        );
        let n: u64 = num
            .parse()
            .map_err(|_| MutationError::invalid("invalid @every interval"))?;
        if n == 0 {
            return Err(MutationError::invalid("interval must be > 0"));
        }
        let secs = match unit.trim() {
            "s" => n,
            "m" => n * 60,
            "h" => n * 3600,
            "d" => n * 86400,
            _ => return Err(MutationError::invalid("interval unit must be s/m/h/d")),
        };
        if secs > 366 * 86400 {
            return Err(MutationError::invalid("interval too long"));
        }
        return Ok(());
    }
    let fields: Vec<&str> = s.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(MutationError::invalid(
            "cron schedule needs 5 fields or @every",
        ));
    }
    for field in fields {
        if field.is_empty()
            || !field
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | ',' | '-'))
        {
            return Err(MutationError::invalid("invalid cron field"));
        }
    }
    Ok(())
}

fn next_run_preview(schedule: &str, now: u64) -> Option<u64> {
    let s = schedule.trim();
    if let Some(rest) = s.strip_prefix("@every ") {
        let rest = rest.trim();
        let split = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: u64 = rest[..split].parse().ok()?;
        let secs = match rest[split..].trim() {
            "s" => n,
            "m" => n * 60,
            "h" => n * 3600,
            "d" => n * 86400,
            _ => return None,
        };
        return Some(now.saturating_add(secs.saturating_mul(1000)));
    }
    let fields: Vec<&str> = s.split_whitespace().collect();
    if fields.len() == 5 {
        let minute_field = fields[0];
        if let Ok(min) = minute_field.parse::<u64>() {
            let next_min = if now / 60000 % 60 < min {
                (now / 60000 / 60) * 3600 + min * 60
            } else {
                (now / 60000 / 60 + 1) * 3600 + min * 60
            };
            return Some(next_min * 1000);
        }
        return Some(now.saturating_add(60_000));
    }
    None
}

fn item_nbt_sha(nbt_snbt: Option<&str>) -> (u32, String, String, bool) {
    let full = nbt_snbt.unwrap_or("");
    let bytes = full.len().min(u32::MAX as usize) as u32;
    let sha = sha256_hex(full.as_bytes());
    let preview = clean_text(full, 2048);
    let truncated = full.len() > 2048;
    (bytes, sha, preview, truncated)
}

fn new_item_stack(n: &NewItemStack) -> Result<crate::wire::ItemStack, MutationError> {
    if n.item_id.is_empty() || n.item_id.len() > 128 || n.item_id.chars().any(|c| c.is_control()) {
        return Err(MutationError::invalid("invalid item_id"));
    }
    if n.count == 0 || n.count > 255 {
        return Err(MutationError::invalid("item count must be 1..=255"));
    }
    if let Some(snbt) = &n.nbt_snbt {
        if snbt.len() > MAX_NBT_BYTES_PER_STACK {
            return Err(MutationError::invalid("nbt exceeds 8192 bytes"));
        }
        if snbt
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(MutationError::invalid("nbt contains control characters"));
        }
    }
    let (bytes, sha256, preview, truncated) = item_nbt_sha(n.nbt_snbt.as_deref());
    Ok(crate::wire::ItemStack {
        item_id: n.item_id.clone(),
        count: n.count,
        display_name: None,
        durability: None,
        custom_model_data: None,
        lore_preview: Vec::new(),
        nbt: NbtView {
            bytes,
            sha256,
            preview,
            truncated,
        },
    })
}

fn slot_matches(slot: &Option<crate::wire::ItemStack>, expected: &SlotExpectation) -> bool {
    match (slot, expected) {
        (None, SlotExpectation::Empty) => true,
        (
            Some(item),
            SlotExpectation::Item {
                item_id,
                count,
                nbt_sha256,
            },
        ) => item.item_id == *item_id && item.count == *count && item.nbt.sha256 == *nbt_sha256,
        _ => false,
    }
}

fn slots_hash(slots: &[Option<crate::wire::ItemStack>]) -> String {
    sha256_hex(&serde_json::to_vec(slots).unwrap_or_default())
}

fn next_revision(
    revisions: &HashMap<String, u64>,
    key: &str,
    expected: u64,
) -> Result<u64, MutationError> {
    let current = revisions.get(key).copied().unwrap_or(1);
    if current != expected {
        return Err(MutationError::stale(current));
    }
    Ok(current + 1)
}

impl MutationEngine {
    pub fn seed_container(
        &mut self,
        server_id: &str,
        container: &ContainerRef,
        revision: u64,
        capacity: u16,
        slots: Vec<Option<crate::wire::ItemStack>>,
    ) {
        let key = container_key(server_id, container);
        self.containers.insert(
            key,
            ContainerState {
                revision,
                capacity,
                slots,
            },
        );
    }

    pub fn container_revision(&self, server_id: &str, container: &ContainerRef) -> Option<u64> {
        self.containers
            .get(&container_key(server_id, container))
            .map(|c| c.revision)
    }

    pub fn container_slots(
        &self,
        server_id: &str,
        container: &ContainerRef,
    ) -> Option<&[Option<crate::wire::ItemStack>]> {
        self.containers
            .get(&container_key(server_id, container))
            .map(|c| c.slots.as_slice())
    }

    pub fn aggregate_revision(&self, key: &str) -> u64 {
        self.revisions.get(key).copied().unwrap_or(1)
    }

    pub fn lifecycle_state(&self, server_id: &str) -> Option<&LifecycleState> {
        self.lifecycle.get(server_id)
    }

    pub fn broadcasts(&self) -> &[CountdownBroadcast] {
        &self.broadcasts
    }

    pub fn cron_jobs(&self) -> impl Iterator<Item = &CronJob> {
        self.cron_jobs.values()
    }

    pub fn backups(&self) -> impl Iterator<Item = &BackupRecord> {
        self.backups.values()
    }

    pub fn punishments(&self) -> &[Punishment] {
        &self.punishments
    }

    pub fn announcements(&self) -> &[AnnouncementRecord] {
        &self.announcements
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_mutation(
        &self,
        store: &Store,
        principal: &Principal,
        request: &ActionRequest,
        role: &str,
        scope: &str,
        reason: Option<&str>,
        before_sha: Option<&str>,
        after_sha: Option<&str>,
        result: &str,
        error_code: Option<&str>,
        new_revision: Option<u64>,
        request_id: &str,
        step_up_used: bool,
        step_up_method: &str,
        diff_before: Option<&str>,
        diff_after: Option<&str>,
        plugin_requested: &[String],
        required: bool,
    ) -> Result<Option<AuditRecord>, String> {
        let payload = json!({
            "schema_version": 1,
            "actor": principal.actor_id,
            "actor_display": principal.display_name,
            "role": role,
            "scope": scope,
            "action_kind": action_kind_name(request.kind),
            "target": fingerprint_target_label(request),
            "target_fingerprint": action_fingerprint(request),
            "reason": reason,
            "step_up": { "used": step_up_used, "method": step_up_method },
            "request_id": request_id,
            "idempotency_key": request.idempotency_key,
            "expected_revision": request.expected_revision,
            "new_revision": new_revision,
            "before": diff_before,
            "after": diff_after,
            "diff_summary": {
                "before_sha256": diff_before.map(|s| sha256_hex(s.as_bytes())),
                "after_sha256": diff_after.map(|s| sha256_hex(s.as_bytes())),
            },
            "result": result,
            "error_code": error_code,
            "policy_version": self.policy_version,
            "plugin_requested_permissions": plugin_requested,
        });
        let summary = format!(
            "{} {} ({})",
            action_kind_name(request.kind),
            fingerprint_target_label(request),
            result
        );
        let target_label = format!("{}:{}", scope, action_kind_name(request.kind));
        let payload_str = payload.to_string();
        let res = store.append_audit_checked(
            &principal.actor_id,
            action_kind_name(request.kind),
            &summary,
            Some(&target_label),
            before_sha,
            after_sha,
            &payload_str,
        );
        match res {
            Ok(rec) => Ok(Some(rec)),
            Err(e) => {
                if required {
                    Err(e)
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn error_body(
        &self,
        err: &MutationError,
        audit_event_id: Option<&str>,
        action_id: &str,
    ) -> serde_json::Value {
        let wire = WireError {
            schema_version: 1,
            code: err.code,
            message: err.message.clone(),
            retry_after_ms: None,
            current_revision: err.current_revision,
            details: Some(json!({
                "action_id": action_id,
                "audit_event_id": audit_event_id,
            })),
        };
        serde_json::to_value(wire).unwrap_or_else(|_| {
            json!({
                "schema_version": 1,
                "code": err.code.as_str(),
                "message": err.message,
                "current_revision": err.current_revision,
                "details": { "audit_event_id": audit_event_id }
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn deny(
        &self,
        store: &Store,
        principal: &Principal,
        request: &ActionRequest,
        err: MutationError,
        role: &str,
        scope: &str,
        reason: Option<&str>,
        step_up_used: bool,
        step_up_method: &str,
        request_id: &str,
        plugin_requested: &[String],
    ) -> MutationHttpOutcome {
        let result = match err.code {
            ErrorCode::StaleRevision | ErrorCode::SlotMismatch => "conflict",
            ErrorCode::InvalidInput
            | ErrorCode::UnsupportedSchema
            | ErrorCode::IdempotencyConflict => "error",
            _ => "denied",
        };
        let audit = self
            .audit_mutation(
                store,
                principal,
                request,
                role,
                scope,
                reason,
                None,
                None,
                result,
                Some(err.code.as_str()),
                err.current_revision,
                request_id,
                step_up_used,
                step_up_method,
                None,
                None,
                plugin_requested,
                false,
            )
            .ok()
            .flatten();
        let audit_id = audit.as_ref().map(|a| a.event_id.as_str());
        MutationHttpOutcome {
            status: err.status,
            body: self.error_body(&err, audit_id, &request.action_id),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &mut self,
        store: &Store,
        principal: &Principal,
        request: &ActionRequest,
        resolve_node: &dyn Fn(&str) -> Option<String>,
        plugin: Option<&PluginActionClaim>,
    ) -> MutationHttpOutcome {
        let now = now_ms();
        let request_id = make_uuidv7(now);
        let step_up_method = match &principal.method {
            crate::auth::AuthMethod::Session { .. } => "session",
            crate::auth::AuthMethod::Bearer => "bearer",
            crate::auth::AuthMethod::DevLoopback => "dev",
            crate::auth::AuthMethod::Tailscale => "tailscale",
        };
        let plugin_requested: Vec<String> = plugin
            .map(|p| p.requested_permissions.clone())
            .unwrap_or_default();

        if request.schema_version != crate::wire::PANEL_WIRE_VERSION {
            let err = MutationError::new(
                400,
                ErrorCode::UnsupportedSchema,
                "unsupported schema_version",
            );
            return MutationHttpOutcome {
                status: 400,
                body: self.error_body(&err, None, &request.action_id),
            };
        }
        if request.kind != request.input.kind() {
            let err = MutationError::invalid("action kind does not match input kind");
            return self.deny(
                store,
                principal,
                request,
                err,
                "none",
                "none",
                request.reason.as_deref(),
                false,
                step_up_method,
                &request_id,
                &plugin_requested,
            );
        }
        if !idempotency_key_valid(&request.idempotency_key) {
            let err = MutationError::invalid("invalid idempotency_key");
            return self.deny(
                store,
                principal,
                request,
                err,
                "none",
                "none",
                request.reason.as_deref(),
                false,
                step_up_method,
                &request_id,
                &plugin_requested,
            );
        }
        let target_scope = match resolve_request_scope(request, resolve_node) {
            Ok(s) => s,
            Err(err) => {
                return self.deny(
                    store,
                    principal,
                    request,
                    err,
                    "none",
                    "none",
                    request.reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
            }
        };
        let scope_label = target_scope.label();
        let subtype_floor = match &request.input {
            ActionInput::ServerLifecycle {
                op: LifecycleOp::GracefulStop | LifecycleOp::Kill,
                ..
            } => Some(DangerLevel::Destructive),
            _ => None,
        };
        let (auth, policy) = match rbac::authorize_action(
            &principal.grants,
            request.kind,
            &target_scope,
            plugin,
            subtype_floor,
        ) {
            Ok(v) => v,
            Err(reason) => {
                let err = MutationError::new(
                    403,
                    ErrorCode::Forbidden,
                    format!("forbidden: {}", reason.as_str()),
                );
                return self.deny(
                    store,
                    principal,
                    request,
                    err,
                    "none",
                    &scope_label,
                    request.reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
            }
        };

        // Idempotency replay check happens before step-up consumption and execution.
        let req_hash = request_hash(request);
        let cache_key = (principal.actor_id.clone(), request.idempotency_key.clone());
        if let Some(cached) = self.idempotency.get(&cache_key).cloned() {
            if cached.expires_at_ms <= now {
                self.idempotency.remove(&cache_key);
            } else if cached.request_hash != req_hash {
                let err = MutationError::new(
                    409,
                    ErrorCode::IdempotencyConflict,
                    "idempotency_key was reused with a different request body",
                );
                return self.deny(
                    store,
                    principal,
                    request,
                    err,
                    auth.role.as_str(),
                    &scope_label,
                    request.reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
            } else {
                let mut body = cached.body;
                if body.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    body["outcome"] = json!("already_applied");
                }
                return MutationHttpOutcome {
                    status: cached.status,
                    body,
                };
            }
        }

        let reason = match validate_reason(request.reason.as_deref(), policy.requires_reason) {
            Ok(r) => r,
            Err(err) => {
                let outcome = self.deny(
                    store,
                    principal,
                    request,
                    err,
                    auth.role.as_str(),
                    &scope_label,
                    request.reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
                return self.cache_and_return(cache_key, req_hash, now, outcome);
            }
        };

        // Issue + verify signed ActorAssertion (panel -> bridge two-plane enforcement).
        let fingerprint = action_fingerprint(request);
        let (node_id, server_id) = match &target_scope {
            TargetScope::Node { node_id } => (Some(node_id.clone()), None),
            TargetScope::Server { server_id, node_id } => {
                (node_id.clone(), Some(server_id.clone()))
            }
            _ => (None, None),
        };
        let assertion = ActorAssertion::issue(
            &self.assertion_secret,
            &principal.actor_id,
            auth.role,
            auth.scope.clone(),
            auth.permission,
            request.kind,
            &fingerprint,
            node_id.as_deref(),
            server_id.as_deref(),
            request.expected_revision,
            &request_id,
            &request.idempotency_key,
            self.policy_version,
            now,
        );
        let expectation = AssertionExpectation {
            actor_id: &principal.actor_id,
            permission: auth.permission,
            action_kind: request.kind,
            target_fingerprint: &fingerprint,
            node_id: node_id.as_deref(),
            server_id: server_id.as_deref(),
            expected_revision: request.expected_revision,
            request_id: &request_id,
            idempotency_key: &request.idempotency_key,
            policy_version: self.policy_version,
        };
        if let Err(e) = rbac::verify_actor_assertion(
            &self.assertion_secret,
            &assertion,
            &expectation,
            now,
            &self.assertion_replay,
        ) {
            let code = if e == rbac::AssertionError::StalePolicy {
                ErrorCode::StalePolicy
            } else {
                ErrorCode::Forbidden
            };
            let err = MutationError::new(
                403,
                code,
                format!("actor assertion rejected: {}", e.as_str()),
            );
            let outcome = self.deny(
                store,
                principal,
                request,
                err,
                auth.role.as_str(),
                &scope_label,
                reason.as_deref(),
                false,
                step_up_method,
                &request_id,
                &plugin_requested,
            );
            return self.cache_and_return(cache_key, req_hash, now, outcome);
        }

        let prepared = match self.prepare_action(
            request,
            &target_scope,
            &auth,
            principal,
            reason.as_deref(),
            now,
        ) {
            Ok(p) => p,
            Err(err) => {
                let outcome = self.deny(
                    store,
                    principal,
                    request,
                    err,
                    auth.role.as_str(),
                    &scope_label,
                    reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
                return self.cache_and_return(cache_key, req_hash, now, outcome);
            }
        };

        let mut step_up_used = false;
        if policy.requires_step_up {
            let Some(token) = request
                .step_up_token
                .as_deref()
                .filter(|t| !t.trim().is_empty())
            else {
                let err = MutationError::new(
                    403,
                    ErrorCode::StepUpRequired,
                    "re-authentication (step-up) is required for this action",
                );
                let outcome = self.deny(
                    store,
                    principal,
                    request,
                    err,
                    auth.role.as_str(),
                    &scope_label,
                    reason.as_deref(),
                    false,
                    step_up_method,
                    &request_id,
                    &plugin_requested,
                );
                return self.cache_and_return(cache_key, req_hash, now, outcome);
            };
            let kind_name = action_kind_name(request.kind);
            match store.consume_step_up_ticket(
                token,
                principal.step_up_session_id(),
                &principal.actor_id,
                kind_name,
                &fingerprint,
                Some(request.expected_revision),
            ) {
                Ok(_) => step_up_used = true,
                Err(StepUpFailure::Invalid)
                | Err(StepUpFailure::Expired)
                | Err(StepUpFailure::Mismatch)
                | Err(StepUpFailure::AlreadyUsed) => {
                    let err = MutationError::new(
                        403,
                        ErrorCode::StepUpRequired,
                        "step-up ticket is invalid, expired, reused, or bound to another target",
                    );
                    let outcome = self.deny(
                        store,
                        principal,
                        request,
                        err,
                        auth.role.as_str(),
                        &scope_label,
                        reason.as_deref(),
                        false,
                        step_up_method,
                        &request_id,
                        &plugin_requested,
                    );
                    return self.cache_and_return(cache_key, req_hash, now, outcome);
                }
            }
        }

        // Fail closed: write hash-chained audit before applying the mutation.
        let audit = match self.audit_mutation(
            store,
            principal,
            request,
            auth.role.as_str(),
            &scope_label,
            reason.as_deref(),
            Some(&prepared.before_sha),
            Some(&prepared.after_sha),
            "applied",
            None,
            Some(prepared.new_revision),
            &request_id,
            step_up_used,
            step_up_method,
            Some(&prepared.diff_before),
            Some(&prepared.diff_after),
            &plugin_requested,
            true,
        ) {
            Ok(Some(rec)) => rec,
            _ => {
                let err = MutationError::new(
                    503,
                    ErrorCode::AuditUnavailable,
                    "audit sink unavailable; mutation rejected before execution",
                );
                return MutationHttpOutcome {
                    status: 503,
                    body: self.error_body(&err, None, &request.action_id),
                };
            }
        };

        for mutation in prepared.mutations {
            match mutation {
                StateMutation::SetContainer { key, state } => {
                    self.containers.insert(key, state);
                }
                StateMutation::SetRevision { key, revision } => {
                    self.revisions.insert(key, revision);
                }
                StateMutation::PutCron { job } => {
                    self.cron_jobs.insert(job.job_id.clone(), job);
                }
                StateMutation::RemoveCron { job_id } => {
                    self.cron_jobs.remove(&job_id);
                }
                StateMutation::PutBackup { backup } => {
                    self.backups.insert(backup.backup_id.clone(), backup);
                }
                StateMutation::RemoveBackup { backup_id, .. } => {
                    self.backups.remove(&backup_id);
                }
                StateMutation::PushBroadcast { broadcast } => {
                    self.broadcasts.push(broadcast);
                    if self.broadcasts.len() > 200 {
                        let excess = self.broadcasts.len() - 200;
                        self.broadcasts.drain(0..excess);
                    }
                }
                StateMutation::PushAnnouncement { record } => {
                    self.announcements.push(record);
                    if self.announcements.len() > 500 {
                        let excess = self.announcements.len() - 500;
                        self.announcements.drain(0..excess);
                    }
                }
                StateMutation::PushPunishment { punishment } => {
                    self.punishments.push(punishment);
                    if self.punishments.len() > 2000 {
                        let excess = self.punishments.len() - 2000;
                        self.punishments.drain(0..excess);
                    }
                }
                StateMutation::SetLifecycle { state } => {
                    self.lifecycle.insert(state.server_id.clone(), state);
                }
            }
        }

        let result = PanelActionResult {
            schema_version: 1,
            ok: true,
            action_id: request.action_id.clone(),
            request_id: request_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            outcome: ActionOutcome::Applied,
            new_revision: Some(prepared.new_revision),
            audit_event_id: audit.event_id.clone(),
            refresh: RefreshHint {
                panel: false,
                widget_ids: Vec::new(),
            },
            result: Some(prepared.result),
        };
        let body = serde_json::to_value(&result).unwrap_or_else(|_| json!({"ok": true}));
        let outcome = MutationHttpOutcome { status: 200, body };
        self.cache_and_return(cache_key, req_hash, now, outcome)
    }

    fn cache_and_return(
        &mut self,
        cache_key: (String, String),
        req_hash: String,
        now: u64,
        outcome: MutationHttpOutcome,
    ) -> MutationHttpOutcome {
        if outcome.status == 200 {
            self.idempotency.insert(
                cache_key,
                CachedOutcome {
                    request_hash: req_hash,
                    expires_at_ms: now.saturating_add(IDEMPOTENCY_TTL_MS),
                    status: outcome.status,
                    body: outcome.body.clone(),
                },
            );
        }
        outcome
    }

    fn prepare_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        auth: &Authorization,
        principal: &Principal,
        reason: Option<&str>,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        match &request.input {
            ActionInput::InventorySlotEdit { container, edits } => {
                self.prepare_inventory(request, container, edits, target_scope, now)
            }
            ActionInput::ServerLifecycle {
                server_id,
                op,
                countdown_secs,
            } => self.prepare_lifecycle(request, server_id, *op, *countdown_secs, now),
            ActionInput::CronUpsert {
                job_id,
                name,
                schedule,
                action,
                enabled,
            } => self.prepare_cron_upsert(
                request,
                job_id.as_deref(),
                name,
                schedule,
                *action,
                *enabled,
                target_scope,
                now,
            ),
            ActionInput::CronDelete { job_id } => {
                self.prepare_cron_delete(request, job_id, target_scope, now)
            }
            ActionInput::CronRunNow { job_id } => {
                self.prepare_cron_run_now(request, job_id, target_scope, now)
            }
            ActionInput::BackupCreate { server_id, label } => {
                self.prepare_backup_create(request, server_id, label.as_deref(), target_scope, now)
            }
            ActionInput::BackupRestore {
                server_id,
                backup_id,
                confirm_sha256,
            } => self.prepare_backup_restore(
                request,
                server_id,
                backup_id,
                confirm_sha256,
                target_scope,
                now,
            ),
            ActionInput::BackupDelete {
                server_id,
                backup_id,
            } => self.prepare_backup_delete(request, server_id, backup_id, target_scope, now),
            ActionInput::AnnouncementSend { scope, message } => {
                self.prepare_announcement(request, scope, message, principal, now)
            }
            ActionInput::Moderation {
                player_id,
                op,
                duration_secs,
            } => self.prepare_moderation(
                request,
                player_id,
                *op,
                *duration_secs,
                reason.unwrap_or(""),
                auth,
                principal,
                now,
            ),
            ActionInput::ConsoleCommand { .. }
            | ActionInput::FileWrite { .. }
            | ActionInput::FileDelete { .. }
            | ActionInput::FileRename { .. } => Err(MutationError::invalid(
                "action kind is not enabled in this slice",
            )),
        }
    }

    fn prepare_inventory(
        &self,
        request: &ActionRequest,
        container: &ContainerRef,
        edits: &[crate::wire::SlotEdit],
        target_scope: &TargetScope,
        _now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let ActionTarget::Container {
            server_id,
            container: target_container,
        } = &request.target
        else {
            return Err(MutationError::invalid(
                "InventorySlotEdit requires a container target",
            ));
        };
        if target_container != container {
            return Err(MutationError::invalid(
                "target container does not match input container",
            ));
        }
        if let TargetScope::Server {
            server_id: scope_sid,
            ..
        } = target_scope
            && scope_sid != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        if edits.is_empty() {
            return Err(MutationError::invalid("at least one slot edit is required"));
        }
        if edits.len() > MAX_SLOT_EDITS_PER_ACTION {
            return Err(MutationError::invalid(
                "too many slot edits (max 16 per action)",
            ));
        }
        let key = container_key(server_id, container);
        let current = self
            .containers
            .get(&key)
            .cloned()
            .unwrap_or_else(|| ContainerState::new(container_capacity(container), 1));
        if request.expected_revision != current.revision {
            return Err(MutationError::stale(current.revision));
        }
        let before_hash = slots_hash(&current.slots);
        let mut next = current.slots.clone();
        let mut seen_indices = std::collections::HashSet::new();
        for edit in edits {
            if !seen_indices.insert(edit.index) {
                return Err(MutationError::invalid("duplicate slot index in batch"));
            }
            if edit.index >= current.capacity {
                return Err(MutationError::invalid("slot index out of range"));
            }
            let slot = &next[edit.index as usize];
            if !slot_matches(slot, &edit.expected) {
                return Err(MutationError::new(
                    409,
                    ErrorCode::SlotMismatch,
                    format!("slot {} expectation mismatch", edit.index),
                ));
            }
            next[edit.index as usize] = match &edit.new_item {
                Some(n) => Some(new_item_stack(n)?),
                None => None,
            };
        }
        let after_hash = slots_hash(&next);
        let new_revision = current.revision + 1;
        let before_json = serde_json::to_string(&current.slots).unwrap_or_default();
        let after_json = serde_json::to_string(&next).unwrap_or_default();
        let result = json!({
            "container": container,
            "edited_slots": edits.iter().map(|e| e.index).collect::<Vec<_>>(),
            "revision": new_revision,
            "before_sha256": before_hash,
            "after_sha256": after_hash,
        });
        Ok(PreparedAction {
            before_sha: before_hash.clone(),
            after_sha: after_hash.clone(),
            new_revision,
            result,
            mutations: vec![StateMutation::SetContainer {
                key,
                state: ContainerState {
                    revision: new_revision,
                    capacity: current.capacity,
                    slots: next,
                },
            }],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_lifecycle(
        &self,
        request: &ActionRequest,
        server_id: &str,
        op: LifecycleOp,
        countdown_secs: u16,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if server_id.is_empty() || server_id.len() > 64 {
            return Err(MutationError::invalid("invalid server_id"));
        }
        if countdown_secs > 3600 {
            return Err(MutationError::invalid("countdown_secs exceeds cap"));
        }
        let key = format!("lifecycle:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let current = self.lifecycle.get(server_id);
        let before_json = serde_json::to_string(&current).unwrap_or_default();
        let status = match op {
            LifecycleOp::Start => "running",
            LifecycleOp::GracefulStop => "stopping",
            LifecycleOp::Restart => "restarting",
            LifecycleOp::Kill => "stopped",
        };
        let op_name = serde_json::to_value(op)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".into());
        let state = LifecycleState {
            server_id: server_id.to_string(),
            status: status.to_string(),
            last_op: op_name.clone(),
            revision: new_revision,
            updated_at_ms: now,
        };
        let mut mutations = vec![
            StateMutation::SetRevision {
                key: key.clone(),
                revision: new_revision,
            },
            StateMutation::SetLifecycle {
                state: state.clone(),
            },
        ];
        let broadcast_seq = self.broadcasts.last().map(|b| b.seq + 1).unwrap_or(1);
        let mut broadcasts = Vec::new();
        if op == LifecycleOp::GracefulStop && countdown_secs > 0 {
            let msg = format!(
                "[Server] {} will stop gracefully in {}s",
                server_id, countdown_secs
            );
            broadcasts.push(CountdownBroadcast {
                seq: broadcast_seq,
                server_id: server_id.to_string(),
                op: op_name.clone(),
                countdown_secs,
                message: msg.clone(),
                ts_ms: now,
            });
            mutations.push(StateMutation::PushBroadcast {
                broadcast: broadcasts[0].clone(),
            });
        }
        let after_json = serde_json::to_string(&state).unwrap_or_default();
        let result = json!({
            "server_id": server_id,
            "op": op_name,
            "countdown_secs": countdown_secs,
            "status": status,
            "revision": new_revision,
            "broadcasts": broadcasts,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations,
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn server_scope_from_target(target: &ActionTarget) -> Result<String, MutationError> {
        match target {
            ActionTarget::Server { server_id } => Ok(server_id.clone()),
            _ => Err(MutationError::invalid("a server target is required")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_cron_upsert(
        &self,
        request: &ActionRequest,
        job_id: Option<&str>,
        name: &str,
        schedule: &str,
        action: CronActionKind,
        enabled: bool,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let server_id = Self::server_scope_from_target(&request.target)?;
        validate_schedule(schedule)?;
        let name = name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(|c| c.is_control()) {
            return Err(MutationError::invalid("invalid cron job name"));
        }
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != &server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let key = format!("cron:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let job_id = match job_id {
            Some(id) if !id.trim().is_empty() => {
                if id.len() > 64 || id.chars().any(|c| c.is_control()) {
                    return Err(MutationError::invalid("invalid job_id"));
                }
                id.to_string()
            }
            _ => make_uuidv7(now),
        };
        if self.cron_jobs.len() >= 256 && !self.cron_jobs.contains_key(&job_id) {
            return Err(MutationError::new(
                409,
                ErrorCode::CapExceeded,
                "cron job cap reached",
            ));
        }
        let existing = self.cron_jobs.get(&job_id);
        let before_json = serde_json::to_string(&existing).unwrap_or_default();
        let job = CronJob {
            job_id: job_id.clone(),
            server_id: server_id.clone(),
            name: name.to_string(),
            schedule: schedule.trim().to_string(),
            action,
            enabled,
            created_at_ms: existing.map(|j| j.created_at_ms).unwrap_or(now),
            updated_at_ms: now,
            last_run_ms: existing.and_then(|j| j.last_run_ms),
            next_run_ms: if enabled {
                next_run_preview(schedule, now)
            } else {
                None
            },
        };
        let after_json = serde_json::to_string(&job).unwrap_or_default();
        let result = json!({
            "job": job,
            "revision": new_revision,
            "next_run_preview_ms": job.next_run_ms,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PutCron { job },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_cron_delete(
        &self,
        request: &ActionRequest,
        job_id: &str,
        target_scope: &TargetScope,
        _now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let server_id = Self::server_scope_from_target(&request.target)?;
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != &server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let Some(job) = self.cron_jobs.get(job_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "cron job not found",
            ));
        };
        if job.server_id != server_id {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "cron job not found",
            ));
        }
        let key = format!("cron:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(job).unwrap_or_default();
        let result = json!({ "deleted_job_id": job_id, "revision": new_revision });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(b"{}"),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::RemoveCron {
                    job_id: job_id.to_string(),
                },
            ],
            diff_before: before_json,
            diff_after: "{}".into(),
        })
    }

    fn prepare_cron_run_now(
        &self,
        request: &ActionRequest,
        job_id: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let server_id = Self::server_scope_from_target(&request.target)?;
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != &server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let Some(job) = self.cron_jobs.get(job_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "cron job not found",
            ));
        };
        if job.server_id != server_id {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "cron job not found",
            ));
        }
        let key = format!("cron:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(job).unwrap_or_default();
        let mut updated = job.clone();
        updated.last_run_ms = Some(now);
        updated.updated_at_ms = now;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let mut mutations = vec![
            StateMutation::SetRevision {
                key,
                revision: new_revision,
            },
            StateMutation::PutCron {
                job: updated.clone(),
            },
        ];
        let mut backup_id = None;
        if matches!(updated.action, CronActionKind::BackupCreate) {
            let bkey = format!("backups:{server_id}");
            let _ = bkey;
            let id = format!("b-{}", make_uuidv7(now));
            let manifest = sha256_hex(format!("{server_id}|cron|{job_id}|{now}|{id}").as_bytes());
            let record = BackupRecord {
                backup_id: id.clone(),
                server_id: server_id.clone(),
                label: Some(format!("cron:{}", updated.name)),
                manifest_sha256: manifest,
                size_bytes: 0,
                created_at_ms: now,
                status: "available".into(),
                restored_at_ms: None,
            };
            backup_id = Some(id);
            mutations.push(StateMutation::PutBackup { backup: record });
        }
        let result = json!({
            "job_id": job_id,
            "server_id": server_id,
            "action": updated.action,
            "triggered_backup_id": backup_id,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations,
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_backup_create(
        &self,
        request: &ActionRequest,
        server_id: &str,
        label: Option<&str>,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let target_server = Self::server_scope_from_target(&request.target).ok();
        if let Some(ts) = &target_server
            && ts != server_id
        {
            return Err(MutationError::invalid("target server mismatch"));
        }
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        if let Some(l) = label
            && (l.len() > 128 || l.chars().any(|c| c.is_control()))
        {
            return Err(MutationError::invalid("invalid backup label"));
        }
        let key = format!("backups:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let id = format!("b-{}", make_uuidv7(now));
        let manifest =
            sha256_hex(format!("{server_id}|{}|{now}|{id}", label.unwrap_or("")).as_bytes());
        let record = BackupRecord {
            backup_id: id.clone(),
            server_id: server_id.to_string(),
            label: label.map(str::to_string),
            manifest_sha256: manifest.clone(),
            size_bytes: 0,
            created_at_ms: now,
            status: "available".into(),
            restored_at_ms: None,
        };
        let after_json = serde_json::to_string(&record).unwrap_or_default();
        let result = json!({
            "backup_id": id,
            "server_id": server_id,
            "manifest_sha256": manifest,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(b"[]"),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PutBackup { backup: record },
            ],
            diff_before: "[]".into(),
            diff_after: after_json,
        })
    }

    fn prepare_backup_restore(
        &self,
        request: &ActionRequest,
        server_id: &str,
        backup_id: &str,
        confirm_sha256: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let Some(backup) = self.backups.get(backup_id).cloned() else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "backup not found",
            ));
        };
        if backup.server_id != server_id {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "backup not found",
            ));
        }
        if backup.manifest_sha256 != confirm_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "confirm_sha256 does not match backup manifest",
            ));
        }
        let key = format!("backups:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(&backup).unwrap_or_default();
        let mut restored = backup.clone();
        restored.status = "restored".into();
        restored.restored_at_ms = Some(now);
        let after_json = serde_json::to_string(&restored).unwrap_or_default();
        let result = json!({
            "server_id": server_id,
            "backup_id": backup_id,
            "manifest_sha256": backup.manifest_sha256,
            "restored": true,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PutBackup { backup: restored },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_backup_delete(
        &self,
        request: &ActionRequest,
        server_id: &str,
        backup_id: &str,
        target_scope: &TargetScope,
        _now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let Some(backup) = self.backups.get(backup_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "backup not found",
            ));
        };
        if backup.server_id != server_id {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "backup not found",
            ));
        }
        let key = format!("backups:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(backup).unwrap_or_default();
        let result = json!({
            "server_id": server_id,
            "deleted_backup_id": backup_id,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(b"{}"),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::RemoveBackup {
                    backup_id: backup_id.to_string(),
                },
            ],
            diff_before: before_json,
            diff_after: "{}".into(),
        })
    }

    fn prepare_announcement(
        &self,
        request: &ActionRequest,
        scope: &AnnouncementScope,
        message: &str,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let trimmed = message.trim();
        if trimmed.is_empty() || trimmed.len() > 1024 {
            return Err(MutationError::invalid(
                "announcement message must be 1..=1024 bytes",
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(MutationError::invalid(
                "announcement contains control characters",
            ));
        }
        let scope_label = match scope {
            AnnouncementScope::Network => "network".to_string(),
            AnnouncementScope::Server { server_id } => format!("server:{server_id}"),
        };
        let key = format!("announcements:{scope_label}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let hash = sha256_hex(trimmed.as_bytes());
        let record = AnnouncementRecord {
            id: make_uuidv7(now),
            scope: scope_label.clone(),
            message: trimmed.to_string(),
            message_sha256: hash.clone(),
            actor_id: principal.actor_id.clone(),
            created_at_ms: now,
        };
        let after_json = serde_json::to_string(&record).unwrap_or_default();
        let result = json!({
            "announcement_id": record.id,
            "scope": scope_label,
            "rendered_message": trimmed,
            "message_sha256": hash,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(b"[]"),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PushAnnouncement { record },
            ],
            diff_before: "[]".into(),
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_moderation(
        &self,
        request: &ActionRequest,
        player_id: &str,
        op: ModerationOp,
        duration_secs: Option<u32>,
        reason: &str,
        auth: &Authorization,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let ActionTarget::Player {
            server_id,
            player_id: target_player,
        } = &request.target
        else {
            return Err(MutationError::invalid(
                "moderation action requires a player target",
            ));
        };
        if target_player != player_id {
            return Err(MutationError::invalid("target player mismatch"));
        }
        if player_id.is_empty() || player_id.len() > 128 {
            return Err(MutationError::invalid("invalid player_id"));
        }
        let max_duration = 10u32 * 365 * 24 * 3600;
        if let Some(d) = duration_secs
            && (d == 0 || d > max_duration)
        {
            return Err(MutationError::invalid("duration_secs out of range"));
        }
        if matches!(op, ModerationOp::Tempban) && duration_secs.is_none() {
            return Err(MutationError::invalid("tempban requires duration_secs"));
        }
        if matches!(
            op,
            ModerationOp::Kick | ModerationOp::Warn | ModerationOp::Unban
        ) && duration_secs.is_some()
        {
            return Err(MutationError::invalid(
                "this moderation action does not accept duration_secs",
            ));
        }
        let key = format!("moderation:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let op_name = serde_json::to_value(op)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".into());
        let expires_at_ms = duration_secs.map(|d| now.saturating_add(d as u64 * 1000));
        let punishment = Punishment {
            id: make_uuidv7(now),
            server_id: server_id.clone(),
            player_id: player_id.to_string(),
            op: op_name.clone(),
            duration_secs,
            expires_at_ms,
            reason: reason.to_string(),
            actor_id: principal.actor_id.clone(),
            created_at_ms: now,
        };
        let before_json = serde_json::to_string(
            &self
                .punishments
                .iter()
                .filter(|p| p.server_id == *server_id && p.player_id == *player_id)
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default();
        let after_json = serde_json::to_string(&punishment).unwrap_or_default();
        let result = json!({
            "punishment_id": punishment.id,
            "server_id": server_id,
            "player_id": player_id,
            "op": op_name,
            "duration_secs": duration_secs,
            "expires_at_ms": expires_at_ms,
            "role": auth.role.as_str(),
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PushPunishment { punishment },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }
}

fn resolve_request_scope(
    request: &ActionRequest,
    resolve_node: &dyn Fn(&str) -> Option<String>,
) -> Result<TargetScope, MutationError> {
    match &request.input {
        ActionInput::AnnouncementSend { scope, .. } => match scope {
            AnnouncementScope::Network => Ok(TargetScope::Network),
            AnnouncementScope::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
        },
        ActionInput::ServerLifecycle { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::InventorySlotEdit { .. } => match &request.target {
            ActionTarget::Container { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Err(MutationError::invalid(
                "inventory action needs a container target",
            )),
        },
        ActionInput::Moderation { .. } => match &request.target {
            ActionTarget::Player { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Err(MutationError::invalid(
                "moderation action needs a player target",
            )),
        },
        ActionInput::CronUpsert { .. }
        | ActionInput::CronDelete { .. }
        | ActionInput::CronRunNow { .. }
        | ActionInput::BackupCreate { .. }
        | ActionInput::BackupRestore { .. }
        | ActionInput::BackupDelete { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Panel => Ok(TargetScope::Network),
            _ => Err(MutationError::invalid("a server target is required")),
        },
        ActionInput::ConsoleCommand { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::FileWrite { .. }
        | ActionInput::FileDelete { .. }
        | ActionInput::FileRename { .. } => match &request.target {
            ActionTarget::File { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Ok(TargetScope::Network),
        },
    }
}

impl AppState {
    pub fn execute_mutation(
        &self,
        principal: &Principal,
        request: &ActionRequest,
    ) -> MutationHttpOutcome {
        self.execute_mutation_with_plugin(principal, request, None)
    }

    pub fn execute_mutation_with_plugin(
        &self,
        principal: &Principal,
        request: &ActionRequest,
        plugin: Option<&PluginActionClaim>,
    ) -> MutationHttpOutcome {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        let mut engine = std::mem::take(&mut *guard);
        let resolve = |server_id: &str| self.server(server_id).map(|s| s.node_id.clone());
        let outcome = engine.execute(&self.store, principal, request, &resolve, plugin);
        *guard = engine;
        outcome
    }
}
