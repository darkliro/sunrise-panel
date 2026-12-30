//! E1b versioned mutations, optimistic concurrency, idempotency, and audit.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Principal;
use crate::catalog::CatalogClient;
use crate::config_form::{
    self, ConfigFormView, ConfigPatch, ConfigPreview, ConfigSnapshotRecord, ConfigSnapshotSummary,
};
use crate::datapacks::{
    self, DatapacksError, DatapacksManager, DatapacksPlan, WorldDatapacksState, WorldDatapacksView,
};
use crate::e1e::{
    AnticheatDecisionRecord, AnticheatGroup, AnticheatViolation, AppealRecord, CaseNote,
    EconomyCase, EconomyHealthView, EconomyLedger, LiveOpsRecord, Player360View,
    PlayerTimelineItem, ReportComment, ReportRecord, ReportState, StaffHandover, UnmaskRecord,
    anticheat_group_key, build_anticheat_groups, economy_health, staff_ops_view, validate_note,
    validate_timezone,
};
use crate::mods::{
    self, AppliedMod, ModProvenance, ModRecord, ModsError, ModsManager, ModsPlan, build_package,
    decode_upload_b64, new_rollout_id, new_snapshot_id, validate_server_id,
};
use crate::permissions::{
    self, PermissionError, PermissionPreview, PermissionSnapshotRecord, PermissionSnapshotSummary,
    PermissionTreePatch, PermissionTreeState, PermissionTreeView,
};
use crate::proxy::{self, ForcedHost, ProxyBackend, ProxyState, ProxyView};
use crate::rbac::{
    self, ActorAssertion, AssertionExpectation, Authorization, Permission, PluginActionClaim,
    ReplayCache, TargetScope,
};
use crate::resourcepacks::{
    self, ResourcePackVersion, ResourcepacksError, ResourcepacksManager, ResourcepacksPlan,
    ResourcepacksView,
};
use crate::rollback::{
    self, PreviewKind, PreviewRequest, PreviewResponse, PreviewToken, RollbackPlanEntry,
    RollbackState,
};
use crate::rolling::{ROLLING_STEPS, RollingRestartRun, RollingTransition};
use crate::state::AppState;
use crate::store::{
    AuditRecord, StepUpFailure, Store, make_uuidv7, now_ms, random_bytes, sha256_hex,
    step_up_fingerprint,
};
use crate::supervisor::{ProcessSupervisor, SupervisorError, SupervisorErrorKind};
use crate::wire::{
    ActionInput, ActionKind, ActionOutcome, ActionRequest, ActionTarget, AnnouncementScope,
    AnticheatVerdict, AppealDecision, ContainerRef, CronActionKind, DangerLevel, EconomyCaseStatus,
    ErrorCode, EvidenceKind, EvidenceRef, EvidenceSource, LifecycleOp, LiveOpsAction,
    MAX_NBT_BYTES_PER_STACK, MAX_SLOT_EDITS_PER_ACTION, ModerationOp, NbtView, NewItemStack,
    PanelActionResult, RefreshHint, ReportDisposition, SlotExpectation, WireError, clean_text,
};
use std::collections::BTreeMap;

pub const IDEMPOTENCY_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 2048;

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
    #[serde(default)]
    pub archive_sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    pub status: String,
    pub restored_at_ms: Option<u64>,
    #[serde(default)]
    pub pinned: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IdempotencyCacheKey {
    principal: String,
    action: String,
    server_id: String,
    key: String,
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
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
    pub current_revision: Option<u64>,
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
    SetContainer {
        key: String,
        state: ContainerState,
    },
    SetRevision {
        key: String,
        revision: u64,
    },
    PutCron {
        job: CronJob,
    },
    RemoveCron {
        job_id: String,
    },
    PutBackup {
        backup: BackupRecord,
    },
    RemoveBackup {
        backup_id: String,
    },
    PushBroadcast {
        broadcast: CountdownBroadcast,
    },
    PushAnnouncement {
        record: AnnouncementRecord,
    },
    PushPunishment {
        punishment: Punishment,
    },
    SetLifecycle {
        state: LifecycleState,
    },
    SetRollbackState {
        server_id: String,
        state: RollbackState,
    },
    SetPermissionTree {
        server_id: String,
        state: PermissionTreeState,
    },
    PutPermissionSnapshot {
        record: PermissionSnapshotRecord,
    },
    PutConfigSnapshot {
        record: ConfigSnapshotRecord,
    },
    WriteConfigFile {
        path: PathBuf,
        content: String,
    },
    PutEvidence {
        evidence: EvidenceRef,
        body: Vec<u8>,
    },
    PersistProxy {
        proxy: ProxyState,
    },
    PersistRolling {
        run: RollingRestartRun,
    },
    PutReport {
        report: Box<ReportRecord>,
    },
    PutAnticheatDecision {
        record: AnticheatDecisionRecord,
    },
    PutEconomyCase {
        case: EconomyCase,
    },
    SetStaffHandover {
        handover: StaffHandover,
    },
    PutAppeal {
        appeal: AppealRecord,
    },
    PutLiveOps {
        schedule: LiveOpsRecord,
    },
    PutUnmask {
        key: String,
        record: UnmaskRecord,
    },
    ApplyMods {
        plan: ModsPlan,
    },
    ApplyDatapacks {
        plan: DatapacksPlan,
    },
    ApplyResourcepacks {
        plan: ResourcepacksPlan,
    },
    ConsoleDispatch {
        server_id: String,
        command: String,
    },
    SupervisorLifecycle {
        server_id: String,
        op: LifecycleOp,
    },
    WriteFile {
        server_id: String,
        path: String,
        content: String,
    },
    WriteBackupArchive {
        server_id: String,
        backup_id: String,
        manifest_json: String,
        files: Vec<(String, Vec<u8>)>,
    },
    RestoreBackupArchive {
        server_id: String,
        backup_id: String,
        pre_snapshot_id: String,
        manifest_sha256: String,
    },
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

type StateOp = Box<dyn FnOnce(&mut MutationEngine)>;

enum AppliedEffect {
    ConfigFile {
        path: PathBuf,
        previous: Option<String>,
    },
    ServerFile {
        server_id: String,
        path: String,
        previous: Option<String>,
    },
    BackupArchive {
        root: PathBuf,
        server_id: String,
        backup_id: String,
    },
}

pub struct MutationEngine {
    containers: HashMap<String, ContainerState>,
    revisions: HashMap<String, u64>,
    idempotency: HashMap<IdempotencyCacheKey, CachedOutcome>,
    lifecycle: HashMap<String, LifecycleState>,
    broadcasts: Vec<CountdownBroadcast>,
    cron_jobs: HashMap<String, CronJob>,
    backups: HashMap<String, BackupRecord>,
    punishments: Vec<Punishment>,
    announcements: Vec<AnnouncementRecord>,
    previews: HashMap<String, PreviewToken>,
    rollback_states: HashMap<String, RollbackState>,
    permission_trees: HashMap<String, PermissionTreeState>,
    permission_snapshots: HashMap<String, PermissionSnapshotRecord>,
    config_snapshots: HashMap<String, ConfigSnapshotRecord>,
    proxies: HashMap<String, ProxyState>,
    rolling_runs: HashMap<String, RollingRestartRun>,
    rolling_probe_reasons: HashMap<String, String>,
    reports: BTreeMap<String, ReportRecord>,
    anticheat_violations: Vec<AnticheatViolation>,
    anticheat_decisions: BTreeMap<String, AnticheatDecisionRecord>,
    economy: EconomyLedger,
    coreprotect: Vec<crate::e1e::CoreProtectSummary>,
    appeals: BTreeMap<String, AppealRecord>,
    liveops: BTreeMap<String, LiveOpsRecord>,
    staff_handover: Option<StaffHandover>,
    unmask_records: HashMap<String, UnmaskRecord>,
    files_root: PathBuf,
    config_root: PathBuf,
    panel_data_dir: Option<PathBuf>,
    server_dirs: HashMap<String, PathBuf>,
    supervisor: Option<Arc<ProcessSupervisor>>,
    mods: ModsManager,
    catalog: CatalogClient,
    datapacks: DatapacksManager,
    resourcepacks: ResourcepacksManager,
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
            previews: HashMap::new(),
            rollback_states: HashMap::new(),
            permission_trees: HashMap::new(),
            permission_snapshots: HashMap::new(),
            config_snapshots: HashMap::new(),
            proxies: HashMap::new(),
            rolling_runs: HashMap::new(),
            rolling_probe_reasons: HashMap::new(),
            reports: BTreeMap::new(),
            anticheat_violations: Vec::new(),
            anticheat_decisions: BTreeMap::new(),
            economy: EconomyLedger {
                accounts: Vec::new(),
                transfers: Vec::new(),
                faucets: Vec::new(),
                sinks: Vec::new(),
                item_mint_sink: Vec::new(),
                anomalies: Vec::new(),
                cases: BTreeMap::new(),
            },
            coreprotect: Vec::new(),
            appeals: BTreeMap::new(),
            liveops: BTreeMap::new(),
            staff_handover: None,
            unmask_records: HashMap::new(),
            files_root: PathBuf::from("data/server"),
            config_root: PathBuf::from("data/server/config"),
            panel_data_dir: None,
            server_dirs: HashMap::new(),
            supervisor: None,
            mods: ModsManager::default(),
            catalog: CatalogClient::new(),
            datapacks: DatapacksManager::default(),
            resourcepacks: ResourcepacksManager::default(),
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
        ActionKind::BackupPin => "backup_pin",
        ActionKind::BackupUnpin => "backup_unpin",
        ActionKind::CronUpsert => "cron_upsert",
        ActionKind::CronDelete => "cron_delete",
        ActionKind::CronRunNow => "cron_run_now",
        ActionKind::RollbackExecute => "rollback_execute",
        ActionKind::ConfigApply => "config_apply",
        ActionKind::ConfigUndo => "config_undo",
        ActionKind::PermissionTreeApply => "permission_tree_apply",
        ActionKind::PermissionTreeUndo => "permission_tree_undo",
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
        ActionKind::ModInstallCatalog => "mod_install_catalog",
        ActionKind::ModUploadInstall => "mod_upload_install",
        ActionKind::ModEnable => "mod_enable",
        ActionKind::ModDisable => "mod_disable",
        ActionKind::ModUpdate => "mod_update",
        ActionKind::ModRemove => "mod_remove",
        ActionKind::ModRollback => "mod_rollback",
        ActionKind::ModFleetRollout => "mod_fleet_rollout",
        ActionKind::DatapackInstall => "datapack_install",
        ActionKind::DatapackEnable => "datapack_enable",
        ActionKind::DatapackDisable => "datapack_disable",
        ActionKind::DatapackReorder => "datapack_reorder",
        ActionKind::DatapackRemove => "datapack_remove",
        ActionKind::DatapackRollback => "datapack_rollback",
        ActionKind::DatapackReload => "datapack_reload",
        ActionKind::ResourcePackUpload => "resource_pack_upload",
        ActionKind::ResourcePackActivate => "resource_pack_activate",
        ActionKind::ResourcePackExternalUrlSet => "resource_pack_external_url_set",
        ActionKind::ResourcePackRemove => "resource_pack_remove",
        ActionKind::ResourcePackRollback => "resource_pack_rollback",
        ActionKind::ServerPropertiesApply => "server_properties_apply",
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

fn lifecycle_op_name(op: LifecycleOp) -> &'static str {
    match op {
        LifecycleOp::Start => "start",
        LifecycleOp::GracefulStop => "graceful_stop",
        LifecycleOp::Restart => "restart",
        LifecycleOp::Kill => "kill",
    }
}

fn moderation_op_name(op: ModerationOp) -> &'static str {
    match op {
        ModerationOp::Warn => "warn",
        ModerationOp::Mute => "mute",
        ModerationOp::Kick => "kick",
        ModerationOp::Tempban => "tempban",
        ModerationOp::Ban => "ban",
        ModerationOp::Unban => "unban",
    }
}

fn container_resource(container: &ContainerRef) -> String {
    match container {
        ContainerRef::PlayerInventory { player_id } => format!("player_inventory:{player_id}"),
        ContainerRef::PlayerEnderChest { player_id } => {
            format!("player_ender_chest:{player_id}")
        }
        ContainerRef::PlayerArmor { player_id } => format!("player_armor:{player_id}"),
        ContainerRef::BlockContainer {
            dimension, x, y, z, ..
        } => format!("block:{dimension}:{x}:{y}:{z}"),
        ContainerRef::ModdedCustom { container_id, .. } => {
            format!("modded:{container_id}")
        }
    }
}

pub fn step_up_resource_for_input(input: &ActionInput) -> String {
    match input {
        ActionInput::InventorySlotEdit { container, .. } => container_resource(container),
        ActionInput::ServerLifecycle { server_id, op, .. } => {
            format!("{server_id}:{}", lifecycle_op_name(*op))
        }
        ActionInput::ConsoleCommand { command, .. } => command.clone(),
        ActionInput::Moderation { player_id, op, .. } => {
            format!("{player_id}:{}", moderation_op_name(*op))
        }
        ActionInput::AnnouncementSend { scope, .. } => match scope {
            AnnouncementScope::Network => "network".into(),
            AnnouncementScope::Server { server_id } => server_id.clone(),
        },
        ActionInput::FileWrite { path, .. } | ActionInput::FileDelete { path } => path.clone(),
        ActionInput::FileRename { path, new_path } => format!("{path}->{new_path}"),
        ActionInput::BackupCreate { server_id, .. } => server_id.clone(),
        ActionInput::BackupRestore { backup_id, .. }
        | ActionInput::BackupDelete { backup_id, .. }
        | ActionInput::BackupPin { backup_id, .. }
        | ActionInput::BackupUnpin { backup_id, .. } => backup_id.clone(),
        ActionInput::CronUpsert { job_id, name, .. } => {
            job_id.clone().unwrap_or_else(|| name.clone())
        }
        ActionInput::CronDelete { job_id } | ActionInput::CronRunNow { job_id } => job_id.clone(),
        ActionInput::RollbackExecute { preview_id, .. } => preview_id.clone(),
        ActionInput::ConfigApply { file, .. } | ActionInput::ConfigUndo { file, .. } => {
            file.clone()
        }
        ActionInput::PermissionTreeApply { server_id, .. } => server_id.clone(),
        ActionInput::PermissionTreeUndo { snapshot_id, .. } => snapshot_id.clone(),
        ActionInput::ProxyBackendAdd {
            proxy_id,
            backend_id,
            ..
        }
        | ActionInput::ProxyBackendDrain {
            proxy_id,
            backend_id,
            ..
        }
        | ActionInput::ProxyBackendUndrain {
            proxy_id,
            backend_id,
            ..
        }
        | ActionInput::ProxyBackendRemove {
            proxy_id,
            backend_id,
            ..
        } => format!("{proxy_id}:{backend_id}"),
        ActionInput::ProxyTransferPlayer {
            proxy_id,
            player_id,
            to_backend,
            ..
        } => format!("{proxy_id}:{player_id}:{to_backend}"),
        ActionInput::ProxyMaintenanceSet { proxy_id, .. }
        | ActionInput::ProxyMotdSet { proxy_id, .. }
        | ActionInput::ProxyForcedHostsSet { proxy_id, .. }
        | ActionInput::ProxyCapSet { proxy_id, .. } => proxy_id.clone(),
        ActionInput::RollingRestartStart { group_id, .. } => group_id.clone(),
        ActionInput::RollingRestartPause { run_id }
        | ActionInput::RollingRestartAbort { run_id }
        | ActionInput::RollingRestartResume { run_id } => run_id.clone(),
        ActionInput::ReportClaim { report_id }
        | ActionInput::ReportClose { report_id, .. }
        | ActionInput::ReportEscalate { report_id, .. }
        | ActionInput::ReportComment { report_id, .. } => report_id.clone(),
        ActionInput::AnticheatDecision { item_id, .. } => item_id.clone(),
        ActionInput::EconomyCaseCreate {
            subject_player_id, ..
        } => subject_player_id.clone(),
        ActionInput::EconomyCaseUpdate { case_id, .. } => case_id.clone(),
        ActionInput::PlayerIpUnmask { player_id, .. } => player_id.clone(),
        ActionInput::AppealDecide { appeal_id, .. } => appeal_id.clone(),
        ActionInput::LiveOpsSchedule {
            server_id,
            at_ms,
            schedule_id,
            ..
        } => schedule_id
            .clone()
            .unwrap_or_else(|| format!("{server_id}:{at_ms}")),
        ActionInput::LiveOpsCancel { schedule_id } => schedule_id.clone(),
        ActionInput::StaffHandoverWrite { .. } => "staff_handover".into(),
        ActionInput::ModInstallCatalog { mod_id, .. }
        | ActionInput::ModEnable { mod_id, .. }
        | ActionInput::ModDisable { mod_id, .. }
        | ActionInput::ModUpdate { mod_id, .. }
        | ActionInput::ModRemove { mod_id, .. }
        | ActionInput::ModFleetRollout { mod_id, .. } => mod_id.clone(),
        ActionInput::ModUploadInstall { filename, .. } => filename.clone(),
        ActionInput::ModRollback { snapshot_id, .. } => snapshot_id.clone(),
        ActionInput::DatapackInstall {
            world_id, filename, ..
        } => format!("{world_id}:{filename}"),
        ActionInput::DatapackEnable {
            world_id, pack_id, ..
        }
        | ActionInput::DatapackDisable {
            world_id, pack_id, ..
        }
        | ActionInput::DatapackRemove {
            world_id, pack_id, ..
        } => format!("{world_id}:{pack_id}"),
        ActionInput::DatapackReorder { world_id, .. }
        | ActionInput::DatapackReload { world_id, .. } => world_id.clone(),
        ActionInput::DatapackRollback {
            world_id,
            snapshot_id,
            ..
        } => format!("{world_id}:{snapshot_id}"),
        ActionInput::ResourcePackUpload { filename, .. } => filename.clone(),
        ActionInput::ResourcePackActivate { version_id, .. }
        | ActionInput::ResourcePackRemove { version_id, .. } => version_id.clone(),
        ActionInput::ResourcePackExternalUrlSet { url, .. } => url.clone(),
        ActionInput::ResourcePackRollback { snapshot_id, .. } => snapshot_id.clone(),
        ActionInput::ServerPropertiesApply { .. } => "server.properties".into(),
    }
}

pub fn step_up_server_id(request: &ActionRequest) -> String {
    let from_target = target_server_id(&request.target);
    if !from_target.is_empty() {
        return from_target;
    }
    match &request.input {
        ActionInput::ServerLifecycle { server_id, .. }
        | ActionInput::ConsoleCommand { server_id, .. }
        | ActionInput::BackupCreate { server_id, .. }
        | ActionInput::BackupRestore { server_id, .. }
        | ActionInput::BackupDelete { server_id, .. }
        | ActionInput::BackupPin { server_id, .. }
        | ActionInput::BackupUnpin { server_id, .. }
        | ActionInput::ConfigApply { server_id, .. }
        | ActionInput::ConfigUndo { server_id, .. }
        | ActionInput::PermissionTreeApply { server_id, .. }
        | ActionInput::PermissionTreeUndo { server_id, .. }
        | ActionInput::PlayerIpUnmask { server_id, .. }
        | ActionInput::LiveOpsSchedule { server_id, .. }
        | ActionInput::ModInstallCatalog { server_id, .. }
        | ActionInput::ModUploadInstall { server_id, .. }
        | ActionInput::ModEnable { server_id, .. }
        | ActionInput::ModDisable { server_id, .. }
        | ActionInput::ModUpdate { server_id, .. }
        | ActionInput::ModRemove { server_id, .. }
        | ActionInput::ModRollback { server_id, .. }
        | ActionInput::DatapackInstall { server_id, .. }
        | ActionInput::DatapackEnable { server_id, .. }
        | ActionInput::DatapackDisable { server_id, .. }
        | ActionInput::DatapackReorder { server_id, .. }
        | ActionInput::DatapackRemove { server_id, .. }
        | ActionInput::DatapackRollback { server_id, .. }
        | ActionInput::DatapackReload { server_id, .. }
        | ActionInput::ResourcePackUpload { server_id, .. }
        | ActionInput::ResourcePackActivate { server_id, .. }
        | ActionInput::ResourcePackExternalUrlSet { server_id, .. }
        | ActionInput::ResourcePackRemove { server_id, .. }
        | ActionInput::ResourcePackRollback { server_id, .. }
        | ActionInput::ServerPropertiesApply { server_id, .. } => server_id.clone(),
        ActionInput::AnnouncementSend {
            scope: AnnouncementScope::Server { server_id },
            ..
        } => server_id.clone(),
        _ => String::new(),
    }
}

pub fn request_step_up_fingerprint(request: &ActionRequest) -> String {
    let action = action_kind_name(request.kind);
    let server_id = step_up_server_id(request);
    let resource = step_up_resource_for_input(&request.input);
    step_up_fingerprint(
        action,
        &server_id,
        Some(&resource),
        Some(request.expected_revision),
    )
}

fn target_server_id(target: &ActionTarget) -> String {
    match target {
        ActionTarget::Server { server_id }
        | ActionTarget::Player { server_id, .. }
        | ActionTarget::Container { server_id, .. }
        | ActionTarget::File { server_id, .. }
        | ActionTarget::Backup { server_id, .. }
        | ActionTarget::Config { server_id, .. } => server_id.clone(),
        _ => String::new(),
    }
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

const MAX_BACKUP_FILES: usize = 4096;
const MAX_BACKUP_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BACKUP_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
static BACKUP_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFileEntry {
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    server_id: String,
    created_at_ms: u64,
    #[serde(default)]
    archive_sha256: String,
    files: Vec<BackupFileEntry>,
}

struct BackupSnapshot {
    files: Vec<(String, Vec<u8>)>,
    manifest_json: String,
    manifest_sha256: String,
    archive_sha256: String,
    size_bytes: u64,
    file_count: usize,
}

fn safe_backup_rel(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && !path.chars().any(|c| c.is_control())
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn backup_dir(root: &Path, server_id: &str, backup_id: &str) -> PathBuf {
    root.join("backups").join(server_id).join(backup_id)
}

type BackupFileBytes = Vec<(String, Vec<u8>)>;

#[cfg(unix)]
fn backup_entry_nlink(md: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.nlink()
}

#[cfg(not(unix))]
fn backup_entry_nlink(_md: &std::fs::Metadata) -> u64 {
    1
}

#[cfg(windows)]
fn backup_is_reparse(md: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn backup_is_reparse(_md: &std::fs::Metadata) -> bool {
    false
}

fn sync_backup_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let handle = std::fs::File::open(dir).map_err(|e| e.to_string())?;
        handle.sync_all().map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn canonical_backup_root(server_root: &Path, server_id: &str) -> Result<PathBuf, String> {
    if server_id.is_empty()
        || server_id.len() > 64
        || server_id == "."
        || server_id == ".."
        || server_id.contains('/')
        || server_id.contains('\\')
        || server_id.chars().any(|c| c.is_control())
    {
        return Err("invalid server id".into());
    }
    std::fs::create_dir_all(server_root).map_err(|e| format!("create server root: {e}"))?;
    let root_md = std::fs::symlink_metadata(server_root).map_err(|e| e.to_string())?;
    if root_md.file_type().is_symlink() || backup_is_reparse(&root_md) || !root_md.is_dir() {
        return Err("server root must be a real directory".into());
    }
    std::fs::canonicalize(server_root).map_err(|e| e.to_string())
}

fn backup_rel_path(base: &Path, path: &Path) -> Option<String> {
    path.strip_prefix(base)
        .ok()
        .and_then(|p| p.to_str())
        .map(|p| p.replace('\\', "/"))
}

fn backup_path_excluded(rel: &str, excluded: &[String]) -> bool {
    excluded.iter().any(|ex| {
        rel == ex
            || rel
                .strip_prefix(ex)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn panel_excluded_rel_paths(
    server_root: &Path,
    archive_root: &Path,
    data_dir: Option<&Path>,
) -> Vec<String> {
    let base = std::fs::canonicalize(server_root).unwrap_or_else(|_| server_root.to_path_buf());
    let mut out = vec!["panel.toml".to_string()];
    let mut add = |path: &Path| {
        let candidate = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let Ok(rel) = candidate.strip_prefix(&base) else {
            return;
        };
        let Some(rel) = rel.to_str().map(|s| s.replace('\\', "/")) else {
            return;
        };
        if safe_backup_rel(&rel) && !out.contains(&rel) {
            out.push(rel);
        }
    };
    add(archive_root);
    add(&archive_root.join("backups"));
    if let Some(data_dir) = data_dir {
        add(data_dir);
    }
    out
}

fn collect_backup_entries(
    root: &Path,
    excluded: &[String],
) -> Result<(Vec<BackupFileEntry>, BackupFileBytes), String> {
    fn walk(
        base: &Path,
        dir: &Path,
        excluded: &[String],
        entries: &mut Vec<BackupFileEntry>,
        files: &mut Vec<(String, Vec<u8>)>,
        total: &mut u64,
    ) -> Result<(), String> {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(rel) = backup_rel_path(base, &path) else {
                return Err("backup path is not valid UTF-8".into());
            };
            if backup_path_excluded(&rel, excluded) {
                continue;
            }
            let md = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if md.file_type().is_symlink() || backup_is_reparse(&md) {
                return Err("backup refuses symlinks/reparse points".into());
            }
            if md.is_dir() {
                walk(base, &path, excluded, entries, files, total)?;
                continue;
            }
            if !md.is_file() {
                return Err("backup refuses FIFO/socket/device/non-regular entries".into());
            }
            if backup_entry_nlink(&md) > 1 {
                return Err("backup refuses hardlinked files".into());
            }
            if entries.len() >= MAX_BACKUP_FILES {
                return Err("backup file count cap exceeded".into());
            }
            if md.len() > MAX_BACKUP_FILE_BYTES {
                return Err("backup file size cap exceeded".into());
            }
            *total = total.saturating_add(md.len());
            if *total > MAX_BACKUP_TOTAL_BYTES {
                return Err("backup total size cap exceeded".into());
            }
            if !safe_backup_rel(&rel) {
                return Err("backup contains unsafe relative path".into());
            }
            let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
            if bytes.len() as u64 > MAX_BACKUP_FILE_BYTES {
                return Err("backup file size cap exceeded".into());
            }
            entries.push(BackupFileEntry {
                path: rel.clone(),
                size_bytes: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
            });
            files.push((rel, bytes));
        }
        Ok(())
    }
    let mut entries = Vec::new();
    let mut files = Vec::new();
    let mut total = 0u64;
    match std::fs::symlink_metadata(root) {
        Ok(md) => {
            if md.file_type().is_symlink() || backup_is_reparse(&md) || !md.is_dir() {
                return Err("backup root must be a real directory".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((entries, files));
        }
        Err(e) => return Err(e.to_string()),
    }
    let canonical = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
    walk(
        &canonical,
        &canonical,
        excluded,
        &mut entries,
        &mut files,
        &mut total,
    )?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((entries, files))
}

fn compute_backup_archive_sha(entries: &[BackupFileEntry]) -> String {
    let mut material = Vec::new();
    for entry in entries {
        material.extend_from_slice(entry.path.as_bytes());
        material.push(0);
        material.extend_from_slice(entry.size_bytes.to_string().as_bytes());
        material.push(0);
        material.extend_from_slice(entry.sha256.as_bytes());
        material.push(b'\n');
    }
    sha256_hex(&material)
}

fn build_backup_manifest(
    server_id: &str,
    now: u64,
    entries: Vec<BackupFileEntry>,
) -> Result<(String, String), MutationError> {
    let archive_sha256 = compute_backup_archive_sha(&entries);
    let manifest = BackupManifest {
        server_id: server_id.to_string(),
        created_at_ms: now,
        archive_sha256,
        files: entries,
    };
    let manifest_json = serde_json::to_string(&manifest)
        .map_err(|e| MutationError::invalid(format!("backup manifest encode failed: {e}")))?;
    let sha = sha256_hex(manifest_json.as_bytes());
    Ok((manifest_json, sha))
}

fn write_backup_archive(
    root: &Path,
    server_id: &str,
    backup_id: &str,
    manifest_json: &str,
    files: &[(String, Vec<u8>)],
) -> Result<(), String> {
    let parent = root.join("backups").join(server_id);
    std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let dir = parent.join(backup_id);
    let tmp = parent.join(format!(
        ".{backup_id}.tmp-{}-{}",
        std::process::id(),
        BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let res: Result<(), String> = (|| {
        std::fs::create_dir_all(tmp.join("files")).map_err(|e| e.to_string())?;
        for (rel, bytes) in files {
            if !safe_backup_rel(rel) {
                return Err("unsafe backup file path".into());
            }
            let dest = tmp.join("files").join(rel);
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let mut f = std::fs::File::create(&dest).map_err(|e| e.to_string())?;
            f.write_all(bytes).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        sync_backup_dir(&tmp.join("files"))?;
        let mut mf = std::fs::File::create(tmp.join("manifest.json")).map_err(|e| e.to_string())?;
        mf.write_all(manifest_json.as_bytes())
            .map_err(|e| e.to_string())?;
        mf.sync_all().map_err(|e| e.to_string())?;
        drop(mf);
        sync_backup_dir(&tmp)?;
        if dir.exists() {
            return Err("backup archive already exists".into());
        }
        std::fs::rename(&tmp, &dir).map_err(|e| e.to_string())?;
        sync_backup_dir(&parent)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
    }
    res
}

fn verify_backup_archive(
    root: &Path,
    server_id: &str,
    backup: &BackupRecord,
) -> Result<(), MutationError> {
    let dir = backup_dir(root, server_id, &backup.backup_id);
    let manifest_path = dir.join("manifest.json");
    let raw = std::fs::read(&manifest_path).map_err(|_| {
        MutationError::new(
            409,
            ErrorCode::Conflict,
            "backup archive is missing or corrupt; integrity verification failed",
        )
    })?;
    if sha256_hex(&raw) != backup.manifest_sha256 {
        return Err(MutationError::new(
            409,
            ErrorCode::Conflict,
            "backup archive checksum mismatch; refusing restore",
        ));
    }
    let manifest: BackupManifest = serde_json::from_slice(&raw).map_err(|_| {
        MutationError::new(
            409,
            ErrorCode::Conflict,
            "backup manifest is corrupt; refusing restore",
        )
    })?;
    if manifest.server_id != server_id {
        return Err(MutationError::new(
            409,
            ErrorCode::Conflict,
            "backup archive belongs to another server",
        ));
    }
    if !manifest.archive_sha256.is_empty()
        && manifest.archive_sha256 != compute_backup_archive_sha(&manifest.files)
    {
        return Err(MutationError::new(
            409,
            ErrorCode::Conflict,
            "backup archive digest mismatch; refusing restore",
        ));
    }
    for entry in &manifest.files {
        if !safe_backup_rel(&entry.path) {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "backup manifest contains an unsafe path",
            ));
        }
        reject_symlink_components(&dir.join("files"), &entry.path).map_err(|_| {
            MutationError::new(
                409,
                ErrorCode::Conflict,
                "backup archive contains a symlink; refusing restore",
            )
        })?;
        let bytes = std::fs::read(dir.join("files").join(&entry.path)).map_err(|_| {
            MutationError::new(
                409,
                ErrorCode::Conflict,
                "backup archive file is missing; integrity verification failed",
            )
        })?;
        if bytes.len() as u64 != entry.size_bytes || sha256_hex(&bytes) != entry.sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "backup archive file checksum mismatch; refusing restore",
            ));
        }
    }
    Ok(())
}

fn reject_symlink_components(base: &std::path::Path, rel: &str) -> Result<(), String> {
    let mut cur = base.to_path_buf();
    for part in rel.split('/') {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() || backup_is_reparse(&md) => {
                return Err("refusing to follow symlinked path".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn prepare_restore_destination(
    server_root: &std::path::Path,
    rel: &str,
) -> Result<PathBuf, String> {
    match std::fs::symlink_metadata(server_root) {
        Ok(md) if md.file_type().is_symlink() || backup_is_reparse(&md) => {
            return Err("refusing symlinked server root".into());
        }
        Ok(md) if !md.is_dir() => return Err("server root is not a directory".into()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(server_root).map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = server_root.to_path_buf();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() || backup_is_reparse(&md) => {
                return Err("refusing to restore through symlinked ancestor".into());
            }
            Ok(md) if !md.is_dir() => {
                return Err("restore ancestor is not a directory".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|e| e.to_string())?;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let dest = cur.join(parts.last().copied().unwrap_or(rel));
    match std::fs::symlink_metadata(&dest) {
        Ok(md) if md.file_type().is_symlink() || backup_is_reparse(&md) => {
            return Err("refusing to restore over symlink".into());
        }
        Ok(md) if md.is_dir() => {
            return Err("refusing to restore over directory".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    Ok(dest)
}

struct ValidatedRestoreArchive {
    manifest: BackupManifest,
    archived: Vec<(String, Vec<u8>)>,
}

fn validate_restore_archive(
    root: &std::path::Path,
    server_id: &str,
    backup_id: &str,
    expected_manifest_sha256: &str,
) -> Result<ValidatedRestoreArchive, String> {
    let backup = backup_dir(root, server_id, backup_id);
    let raw = std::fs::read(backup.join("manifest.json")).map_err(|e| e.to_string())?;
    if sha256_hex(&raw) != expected_manifest_sha256 {
        return Err("backup archive manifest checksum mismatch; refusing restore".into());
    }
    let manifest: BackupManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("corrupt backup manifest: {e}"))?;
    if manifest.server_id != server_id {
        return Err("backup manifest belongs to another server".into());
    }
    let source_root = backup.join("files");
    let mut archived = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        if !safe_backup_rel(&entry.path) {
            return Err("unsafe backup manifest path".into());
        }
        reject_symlink_components(&source_root, &entry.path)?;
        let bytes = std::fs::read(source_root.join(&entry.path)).map_err(|e| e.to_string())?;
        if bytes.len() as u64 != entry.size_bytes || sha256_hex(&bytes) != entry.sha256 {
            return Err("backup archive file checksum mismatch; refusing restore".into());
        }
        archived.push((entry.path.clone(), bytes));
    }
    Ok(ValidatedRestoreArchive { manifest, archived })
}

fn apply_restore_files(
    server_root: &std::path::Path,
    files: &[(String, Vec<u8>)],
    keep: &std::collections::HashSet<&str>,
    excluded: &[String],
) -> Result<(), String> {
    for (rel, bytes) in files {
        if !safe_backup_rel(rel) {
            return Err("unsafe restore path".into());
        }
        if backup_path_excluded(rel, excluded) {
            continue;
        }
        let dest = prepare_restore_destination(server_root, rel)?;
        std::fs::write(&dest, bytes).map_err(|e| e.to_string())?;
    }
    fn prune(
        base: &std::path::Path,
        dir: &std::path::Path,
        keep: &std::collections::HashSet<&str>,
        excluded: &[String],
    ) -> Result<(), String> {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(rel) = backup_rel_path(base, &path) else {
                continue;
            };
            if backup_path_excluded(&rel, excluded) {
                continue;
            }
            let md = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() || backup_is_reparse(&md) {
                continue;
            }
            if md.is_dir() {
                prune(base, &path, keep, excluded)?;
                if std::fs::read_dir(&path)
                    .map(|mut r| r.next().is_none())
                    .unwrap_or(false)
                {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
            if !md.is_file() {
                continue;
            }
            if !keep.contains(rel.as_str()) {
                std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    prune(server_root, server_root, keep, excluded)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_backup_archive(
    archive_root: &std::path::Path,
    server_root: &std::path::Path,
    server_id: &str,
    backup_id: &str,
    pre_snapshot_id: &str,
    expected_manifest_sha256: &str,
    excluded: &[String],
    supervisor: Option<&ProcessSupervisor>,
) -> Result<(), String> {
    let validated =
        validate_restore_archive(archive_root, server_id, backup_id, expected_manifest_sha256)?;
    let (current_entries, current_files) = collect_backup_entries(server_root, excluded)?;
    let (pre_manifest, _) = build_backup_manifest(server_id, now_ms(), current_entries.clone())
        .map_err(|e| e.message)?;
    write_backup_archive(
        archive_root,
        server_id,
        pre_snapshot_id,
        &pre_manifest,
        &current_files,
    )?;
    let was_running = supervisor.map(|s| s.is_running(server_id)).unwrap_or(false);
    if was_running
        && let Some(sup) = supervisor
        && let Err(e) = sup.stop_graceful(server_id)
    {
        return Err(format!(
            "failed to stop server before restore (fail closed): {}",
            e.message
        ));
    }
    let keep: std::collections::HashSet<&str> = validated
        .manifest
        .files
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    let apply_res = apply_restore_files(server_root, &validated.archived, &keep, excluded);
    if let Err(e) = apply_res {
        let pre_keep: std::collections::HashSet<&str> =
            current_entries.iter().map(|e| e.path.as_str()).collect();
        let rollback = apply_restore_files(server_root, &current_files, &pre_keep, excluded);
        if was_running && let Some(sup) = supervisor {
            let _ = sup.start(server_id);
        }
        return Err(match rollback {
            Ok(()) => format!("backup restore failed: {e}; rolled back to pre-change snapshot"),
            Err(re) => format!("backup restore failed: {e}; rollback failed: {re}"),
        });
    }
    if was_running
        && let Some(sup) = supervisor
        && let Err(e) = sup.start(server_id)
    {
        let pre_keep: std::collections::HashSet<&str> =
            current_entries.iter().map(|e| e.path.as_str()).collect();
        let rollback = apply_restore_files(server_root, &current_files, &pre_keep, excluded);
        return Err(match rollback {
            Ok(()) => format!(
                "server restart failed after restore: {}; rolled back to pre-change snapshot",
                e.message
            ),
            Err(re) => format!(
                "server restart failed after restore: {}; rollback failed: {re}",
                e.message
            ),
        });
    }
    Ok(())
}

fn map_supervisor_error(err: SupervisorError) -> MutationError {
    match err.kind {
        SupervisorErrorKind::InvalidBinary => MutationError::new(
            400,
            ErrorCode::InvalidInput,
            format!("local server binary rejected: {}", err.message),
        ),
        SupervisorErrorKind::Conflict => MutationError::new(409, ErrorCode::Conflict, err.message),
        SupervisorErrorKind::Io => MutationError::new(500, ErrorCode::Internal, err.message),
    }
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
            ErrorCode::StaleRevision | ErrorCode::SlotMismatch | ErrorCode::Conflict => "conflict",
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
        let target_scope = match resolve_request_scope(request, resolve_node, &self.reports) {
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
                op: LifecycleOp::GracefulStop | LifecycleOp::Restart | LifecycleOp::Kill,
                ..
            } => Some(DangerLevel::Destructive),
            ActionInput::AppealDecide {
                decision: AppealDecision::Revoke,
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
        let server_key = {
            let target = target_server_id(&request.target);
            if target.is_empty() {
                step_up_server_id(request)
            } else {
                target
            }
        };
        let cache_key = IdempotencyCacheKey {
            principal: principal.actor_id.clone(),
            action: action_kind_name(request.kind).to_string(),
            server_id: server_key,
            key: request.idempotency_key.clone(),
        };
        self.evict_expired_idempotency(now);
        if let Some(cached) = self.idempotency.get(&cache_key).cloned() {
            if cached.request_hash != req_hash {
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
            store,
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
            let step_up_fp = request_step_up_fingerprint(request);
            let consumed = store.consume_step_up_ticket(
                token,
                principal.step_up_session_id(),
                &principal.actor_id,
                kind_name,
                &step_up_fp,
                Some(request.expected_revision),
            );
            match consumed {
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

        let mut state_ops: Vec<StateOp> = Vec::new();
        let mut applied: Vec<AppliedEffect> = Vec::new();
        for mutation in prepared.mutations {
            match mutation {
                StateMutation::SetContainer { key, state } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.containers.insert(key, state);
                    }));
                }
                StateMutation::SetRevision { key, revision } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.revisions.insert(key, revision);
                    }));
                }
                StateMutation::PutCron { job } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.cron_jobs.insert(job.job_id.clone(), job);
                    }));
                }
                StateMutation::RemoveCron { job_id } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.cron_jobs.remove(&job_id);
                    }));
                }
                StateMutation::PutBackup { backup } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.backups.insert(backup.backup_id.clone(), backup);
                    }));
                }
                StateMutation::RemoveBackup { backup_id, .. } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.backups.remove(&backup_id);
                    }));
                }
                StateMutation::PushBroadcast { broadcast } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.broadcasts.push(broadcast);
                        if engine.broadcasts.len() > 200 {
                            let excess = engine.broadcasts.len() - 200;
                            engine.broadcasts.drain(0..excess);
                        }
                    }));
                }
                StateMutation::PushAnnouncement { record } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.announcements.push(record);
                        if engine.announcements.len() > 500 {
                            let excess = engine.announcements.len() - 500;
                            engine.announcements.drain(0..excess);
                        }
                    }));
                }
                StateMutation::PushPunishment { punishment } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.punishments.push(punishment);
                        if engine.punishments.len() > 2000 {
                            let excess = engine.punishments.len() - 2000;
                            engine.punishments.drain(0..excess);
                        }
                    }));
                }
                StateMutation::SetLifecycle { state } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.lifecycle.insert(state.server_id.clone(), state);
                    }));
                }
                StateMutation::SetRollbackState { server_id, state } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.rollback_states.insert(server_id, state);
                    }));
                }
                StateMutation::SetPermissionTree { server_id, state } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.permission_trees.insert(server_id, state);
                    }));
                }
                StateMutation::PutPermissionSnapshot { record } => {
                    state_ops.push(Box::new(move |engine| {
                        engine
                            .permission_snapshots
                            .insert(record.id.clone(), record);
                    }));
                }
                StateMutation::PutConfigSnapshot { record } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.config_snapshots.insert(record.id.clone(), record);
                    }));
                }
                StateMutation::PutReport { report } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.reports.insert(report.report_id.clone(), *report);
                    }));
                }
                StateMutation::PutAnticheatDecision { record } => {
                    state_ops.push(Box::new(move |engine| {
                        engine
                            .anticheat_decisions
                            .insert(record.group_key.clone(), record);
                    }));
                }
                StateMutation::PutEconomyCase { case } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.economy.cases.insert(case.case_id.clone(), case);
                    }));
                }
                StateMutation::SetStaffHandover { handover } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.staff_handover = Some(handover);
                    }));
                }
                StateMutation::PutAppeal { appeal } => {
                    state_ops.push(Box::new(move |engine| {
                        engine.appeals.insert(appeal.appeal_id.clone(), appeal);
                    }));
                }
                StateMutation::PutLiveOps { schedule } => {
                    state_ops.push(Box::new(move |engine| {
                        engine
                            .liveops
                            .insert(schedule.schedule_id.clone(), schedule);
                    }));
                }
                StateMutation::PutUnmask { key, record } => {
                    let audit_event_id = audit.event_id.clone();
                    state_ops.push(Box::new(move |engine| {
                        let mut record = record;
                        record.audit_event_id = audit_event_id;
                        engine.unmask_records.insert(key, record);
                    }));
                }
                StateMutation::WriteConfigFile { path, content } => {
                    let root = self.config_root.clone();
                    let rel = path
                        .strip_prefix(&root)
                        .ok()
                        .and_then(|p| p.to_str())
                        .map(str::to_string);
                    let previous = std::fs::read_to_string(&path).ok();
                    let res = if let Some(rel) = rel {
                        crate::files::FileJail::open(&root).and_then(|jail| {
                            jail.write_text_atomic(&rel, &content)
                                .map(|_| ())
                                .map_err(|_| {
                                    crate::files::FileError::Io("config write failed".into())
                                })
                        })
                    } else {
                        Err(crate::files::FileError::Io(
                            "config path outside root".into(),
                        ))
                    };
                    if let Err(e) = res {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("config write failed: {}", e.message()),
                            &request.action_id,
                        );
                    }
                    applied.push(AppliedEffect::ConfigFile { path, previous });
                }
                StateMutation::PutEvidence { evidence, body } => {
                    if let Err(e) = store.put_evidence_with_id(
                        &evidence.id,
                        evidence_kind_str(evidence.kind),
                        evidence.source.server_id.as_deref(),
                        &evidence.sha256,
                        &evidence.media_type,
                        &body,
                        evidence.collected_at_ms,
                    ) {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("evidence write failed: {e}"),
                            &request.action_id,
                        );
                    }
                }
                StateMutation::PersistProxy { proxy } => {
                    let json_state = serde_json::to_string(&proxy).unwrap_or_else(|_| "{}".into());
                    if let Err(e) = store.put_proxy(&proxy.proxy_id, &json_state, proxy.revision) {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("proxy persist failed: {e}"),
                            &request.action_id,
                        );
                    }
                    state_ops.push(Box::new(move |engine| {
                        engine.proxies.insert(proxy.proxy_id.clone(), proxy);
                    }));
                }
                StateMutation::PersistRolling { run } => {
                    let json_state = serde_json::to_string(&run).unwrap_or_else(|_| "{}".into());
                    if let Err(e) =
                        store.put_rolling_restart(&run.run_id, &json_state, run.revision)
                    {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("rolling restart persist failed: {e}"),
                            &request.action_id,
                        );
                    }
                    state_ops.push(Box::new(move |engine| {
                        engine.rolling_runs.insert(run.run_id.clone(), run);
                    }));
                }
                StateMutation::ApplyMods { plan } => {
                    if let Err(e) = self.mods.apply_plan(&plan) {
                        self.rollback_effects(applied);
                        return self.mods_apply_failed(store, &audit, &e, &request.action_id);
                    }
                    if let ModsPlan::FleetRollout { targets, .. } = &plan {
                        let targets = targets.clone();
                        state_ops.push(Box::new(move |engine| {
                            for target in targets {
                                let key = format!("mods:{target}");
                                let current = engine.revisions.get(&key).copied().unwrap_or(1);
                                engine.revisions.insert(key, current + 1);
                            }
                        }));
                    }
                }
                StateMutation::ApplyDatapacks { plan } => {
                    if let Err(e) = self.datapacks.apply_plan(&plan) {
                        self.rollback_effects(applied);
                        return self.datapacks_apply_failed(store, &audit, &e, &request.action_id);
                    }
                }
                StateMutation::ApplyResourcepacks { plan } => {
                    if let Err(e) = self.resourcepacks.apply_plan(&plan) {
                        self.rollback_effects(applied);
                        return self.resourcepacks_apply_failed(
                            store,
                            &audit,
                            &e,
                            &request.action_id,
                        );
                    }
                }
                StateMutation::ConsoleDispatch { server_id, command } => {
                    if let Some(supervisor) = &self.supervisor
                        && let Err(e) = supervisor
                            .send_console(&server_id, &command)
                            .map_err(map_supervisor_error)
                    {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("console dispatch failed: {}", e.message),
                            &request.action_id,
                        );
                    }
                    store.append_log(
                        &server_id,
                        "info",
                        "panel",
                        &format!("[panel] dispatched console command: {command}"),
                    );
                }
                StateMutation::SupervisorLifecycle { server_id, op } => {
                    if let Some(supervisor) = &self.supervisor
                        && let Err(e) = supervisor
                            .apply_lifecycle(&server_id, op)
                            .map_err(map_supervisor_error)
                    {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("server lifecycle {op:?} failed: {}", e.message),
                            &request.action_id,
                        );
                    }
                }
                StateMutation::WriteFile {
                    server_id,
                    path,
                    content,
                } => {
                    let root = self.server_root_for(&server_id);
                    let jail = crate::files::FileJail::open(&root);
                    let previous = jail
                        .as_ref()
                        .ok()
                        .and_then(|j| j.read_text(&path).ok().map(|r| r.content));
                    let res = jail.and_then(|jail| {
                        jail.write_text_atomic(&path, &content)
                            .map(|_| ())
                            .map_err(|_| crate::files::FileError::Io("file write failed".into()))
                    });
                    if let Err(e) = res {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("file write failed: {}", e.message()),
                            &request.action_id,
                        );
                    }
                    applied.push(AppliedEffect::ServerFile {
                        server_id,
                        path,
                        previous,
                    });
                }
                StateMutation::WriteBackupArchive {
                    server_id,
                    backup_id,
                    manifest_json,
                    files,
                } => {
                    if let Err(e) = write_backup_archive(
                        &self.files_root,
                        &server_id,
                        &backup_id,
                        &manifest_json,
                        &files,
                    ) {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("backup archive write failed: {e}"),
                            &request.action_id,
                        );
                    }
                    applied.push(AppliedEffect::BackupArchive {
                        root: self.files_root.clone(),
                        server_id,
                        backup_id,
                    });
                }
                StateMutation::RestoreBackupArchive {
                    server_id,
                    backup_id,
                    pre_snapshot_id,
                    manifest_sha256,
                } => {
                    let server_root = self.server_root_for(&server_id);
                    let excluded = panel_excluded_rel_paths(
                        &server_root,
                        &self.files_root,
                        self.panel_data_dir.as_deref(),
                    );
                    let restore = restore_backup_archive(
                        &self.files_root,
                        &server_root,
                        &server_id,
                        &backup_id,
                        &pre_snapshot_id,
                        &manifest_sha256,
                        &excluded,
                        self.supervisor.as_deref(),
                    );
                    if let Err(e) = restore {
                        self.rollback_effects(applied);
                        return self.audit_append_failed(
                            store,
                            &audit,
                            &format!("backup restore failed: {e}"),
                            &request.action_id,
                        );
                    }
                }
            }
        }
        for op in state_ops {
            op(self);
        }
        self.consume_preview_for_request(request);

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

    fn rollback_effects(&mut self, applied: Vec<AppliedEffect>) {
        for effect in applied.into_iter().rev() {
            match effect {
                AppliedEffect::ConfigFile { path, previous } => {
                    if let Some(content) = previous {
                        let _ = std::fs::write(&path, content);
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                AppliedEffect::ServerFile {
                    server_id,
                    path,
                    previous,
                } => {
                    let root = self.server_root_for(&server_id);
                    if let Ok(jail) = crate::files::FileJail::open(&root) {
                        match previous {
                            Some(content) => {
                                let _ = jail.write_text_atomic(&path, &content);
                            }
                            None => {
                                let _ = jail.remove_file(&path);
                            }
                        }
                    }
                }
                AppliedEffect::BackupArchive {
                    root,
                    server_id,
                    backup_id,
                } => {
                    let _ = std::fs::remove_dir_all(backup_dir(&root, &server_id, &backup_id));
                }
            }
        }
    }

    fn evict_expired_idempotency(&mut self, now: u64) {
        self.idempotency
            .retain(|_, entry| entry.expires_at_ms > now);
    }

    fn bound_idempotency_cache(&mut self, now: u64) {
        self.evict_expired_idempotency(now);
        while self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            let oldest = self
                .idempotency
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_ms)
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else {
                break;
            };
            self.idempotency.remove(&oldest);
        }
    }

    pub fn idempotency_cache_len(&self) -> usize {
        self.idempotency.len()
    }

    fn cache_and_return(
        &mut self,
        cache_key: IdempotencyCacheKey,
        req_hash: String,
        now: u64,
        outcome: MutationHttpOutcome,
    ) -> MutationHttpOutcome {
        if outcome.status == 200 {
            self.bound_idempotency_cache(now);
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

    #[allow(clippy::too_many_arguments)]
    fn prepare_action(
        &self,
        store: &Store,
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
                preview_id,
                preview_sha256,
            } => self.prepare_backup_restore(
                request,
                server_id,
                backup_id,
                confirm_sha256,
                preview_id.as_deref(),
                preview_sha256.as_deref(),
                target_scope,
                now,
            ),
            ActionInput::BackupDelete {
                server_id,
                backup_id,
            } => self.prepare_backup_delete(request, server_id, backup_id, target_scope, now),
            ActionInput::BackupPin {
                server_id,
                backup_id,
            } => self.prepare_backup_pin(request, server_id, backup_id, true, target_scope, now),
            ActionInput::BackupUnpin {
                server_id,
                backup_id,
            } => self.prepare_backup_pin(request, server_id, backup_id, false, target_scope, now),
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
            ActionInput::RollbackExecute {
                preview_id,
                preview_sha256,
            } => self.prepare_rollback_execute(
                request,
                preview_id,
                preview_sha256,
                target_scope,
                now,
            ),
            ActionInput::ConfigApply {
                server_id,
                file,
                patch,
                base_sha256,
            } => self.prepare_config_apply(
                request,
                server_id,
                file,
                patch,
                base_sha256,
                target_scope,
                now,
            ),
            ActionInput::ConfigUndo {
                server_id,
                file,
                snapshot_id,
            } => self.prepare_config_undo(request, server_id, file, snapshot_id, target_scope, now),
            ActionInput::PermissionTreeApply {
                server_id,
                tree,
                base_sha256,
            } => self.prepare_permission_tree_apply(
                request,
                server_id,
                tree,
                base_sha256,
                auth,
                target_scope,
                now,
            ),
            ActionInput::PermissionTreeUndo {
                server_id,
                snapshot_id,
            } => self.prepare_permission_tree_undo(
                request,
                server_id,
                snapshot_id,
                target_scope,
                now,
            ),
            ActionInput::ProxyBackendAdd { .. }
            | ActionInput::ProxyBackendDrain { .. }
            | ActionInput::ProxyBackendUndrain { .. }
            | ActionInput::ProxyBackendRemove { .. }
            | ActionInput::ProxyTransferPlayer { .. }
            | ActionInput::ProxyMaintenanceSet { .. }
            | ActionInput::ProxyMotdSet { .. }
            | ActionInput::ProxyForcedHostsSet { .. }
            | ActionInput::ProxyCapSet { .. } => {
                self.prepare_proxy_action(request, target_scope, now)
            }
            ActionInput::RollingRestartStart { .. }
            | ActionInput::RollingRestartPause { .. }
            | ActionInput::RollingRestartAbort { .. }
            | ActionInput::RollingRestartResume { .. } => {
                self.prepare_rolling_action(request, target_scope, now)
            }
            ActionInput::ReportClaim { report_id } => {
                self.prepare_report_claim(request, report_id, principal, now)
            }
            ActionInput::ReportClose {
                report_id,
                disposition,
            } => self.prepare_report_close(request, report_id, *disposition, reason, now),
            ActionInput::ReportEscalate { report_id, note } => {
                self.prepare_report_escalate(request, report_id, note.as_deref(), principal, now)
            }
            ActionInput::ReportComment { report_id, comment } => {
                self.prepare_report_comment(request, report_id, comment, principal, now)
            }
            ActionInput::AnticheatDecision {
                item_id,
                decision,
                evidence_ids,
                note,
            } => self.prepare_anticheat_decision(
                store,
                request,
                target_scope,
                item_id,
                *decision,
                evidence_ids,
                note.as_deref(),
                reason,
                principal,
                now,
            ),
            ActionInput::EconomyCaseCreate {
                subject_player_id,
                evidence_ids,
                title,
                anomaly_ids,
                note,
                linked_report_ids,
            } => self.prepare_economy_case_create(
                store,
                request,
                subject_player_id,
                evidence_ids,
                title.as_deref(),
                anomaly_ids,
                note.as_deref(),
                linked_report_ids,
                principal,
                now,
            ),
            ActionInput::EconomyCaseUpdate {
                case_id,
                status,
                note,
                conclusion,
                evidence_ids,
                owner,
                linked_report_ids,
            } => self.prepare_economy_case_update(
                store,
                request,
                case_id,
                *status,
                note.as_deref(),
                conclusion.as_deref(),
                evidence_ids,
                owner.as_deref(),
                linked_report_ids,
                principal,
                now,
            ),
            ActionInput::PlayerIpUnmask {
                server_id,
                player_id,
            } => {
                self.prepare_player_ip_unmask(request, server_id, player_id, principal, reason, now)
            }
            ActionInput::AppealDecide {
                appeal_id,
                decision,
            } => self.prepare_appeal_decide(request, appeal_id, *decision, reason, principal, now),
            ActionInput::LiveOpsSchedule {
                server_id,
                at_ms,
                action,
                timezone,
                message,
                schedule_id,
            } => self.prepare_liveops_schedule(
                request,
                server_id,
                *at_ms,
                *action,
                timezone.as_deref(),
                message.as_deref(),
                schedule_id.as_deref(),
                principal,
                now,
            ),
            ActionInput::LiveOpsCancel { schedule_id } => {
                self.prepare_liveops_cancel(request, schedule_id, reason, principal, now)
            }
            ActionInput::StaffHandoverWrite {
                note,
                unresolved_items,
            } => self.prepare_staff_handover(request, note, unresolved_items, principal, now),
            ActionInput::ModInstallCatalog { .. }
            | ActionInput::ModUploadInstall { .. }
            | ActionInput::ModEnable { .. }
            | ActionInput::ModDisable { .. }
            | ActionInput::ModUpdate { .. }
            | ActionInput::ModRemove { .. }
            | ActionInput::ModRollback { .. }
            | ActionInput::ModFleetRollout { .. } => {
                self.prepare_mods_action(request, target_scope, now)
            }
            ActionInput::DatapackInstall { .. }
            | ActionInput::DatapackEnable { .. }
            | ActionInput::DatapackDisable { .. }
            | ActionInput::DatapackReorder { .. }
            | ActionInput::DatapackRemove { .. }
            | ActionInput::DatapackRollback { .. }
            | ActionInput::DatapackReload { .. } => {
                self.prepare_datapacks_action(request, target_scope, now)
            }
            ActionInput::ResourcePackUpload { .. }
            | ActionInput::ResourcePackActivate { .. }
            | ActionInput::ResourcePackExternalUrlSet { .. }
            | ActionInput::ResourcePackRemove { .. }
            | ActionInput::ResourcePackRollback { .. } => {
                self.prepare_resourcepacks_action(request, target_scope, now)
            }
            ActionInput::ConsoleCommand { server_id, command } => {
                self.prepare_console_command(request, server_id, command, target_scope)
            }
            ActionInput::FileWrite { path, content_b64 } => {
                self.prepare_file_write(request, path, content_b64, target_scope)
            }
            ActionInput::ServerPropertiesApply {
                server_id,
                content,
                updates,
                base_sha256,
            } => self.prepare_server_properties_apply(
                request,
                server_id,
                content.as_deref(),
                updates,
                base_sha256.as_deref(),
                target_scope,
                now,
            ),
            ActionInput::FileDelete { .. } | ActionInput::FileRename { .. } => Err(
                MutationError::invalid("action kind is not enabled in this slice"),
            ),
        }
    }

    fn prepare_console_command(
        &self,
        request: &ActionRequest,
        server_id: &str,
        command: &str,
        target_scope: &TargetScope,
    ) -> Result<PreparedAction, MutationError> {
        if server_id.is_empty() || server_id.len() > 64 || server_id.chars().any(|c| c.is_control())
        {
            return Err(MutationError::invalid("invalid server_id"));
        }
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        if let ActionTarget::Server { server_id: t } = &request.target
            && t != server_id
        {
            return Err(MutationError::invalid("target server mismatch"));
        }
        if command.trim().is_empty() {
            return Err(MutationError::invalid("console command is required"));
        }
        if command.len() > 512 {
            return Err(MutationError::invalid(
                "console command exceeds 512 byte cap",
            ));
        }
        if command
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
        {
            return Err(MutationError::invalid(
                "console command must not contain CR, LF, NUL or control characters",
            ));
        }
        if let Some(supervisor) = &self.supervisor {
            supervisor
                .preflight_console(server_id)
                .map_err(map_supervisor_error)?;
        }
        let command = command.trim_matches(' ').to_string();
        let key = format!("console:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = "null".to_string();
        let after_json = json!({
            "server_id": server_id,
            "command": command,
            "revision": new_revision,
        })
        .to_string();
        let result = json!({
            "server_id": server_id,
            "command": command,
            "dispatched": true,
            "transport": "server-console",
            "shell_executed": false,
            "revision": new_revision,
            "audit_before_dispatch": true,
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
                StateMutation::ConsoleDispatch {
                    server_id: server_id.to_string(),
                    command,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_file_write(
        &self,
        request: &ActionRequest,
        path: &str,
        content_b64: &str,
        target_scope: &TargetScope,
    ) -> Result<PreparedAction, MutationError> {
        let ActionTarget::File {
            server_id,
            path: target_path,
        } = &request.target
        else {
            return Err(MutationError::invalid(
                "file_write requires a file target with server_id and path",
            ));
        };
        if target_path != path {
            return Err(MutationError::invalid("target file path mismatch"));
        }
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let bytes = crate::mods::decode_base64(content_b64)
            .map_err(|e| MutationError::invalid(e.message))?;
        if bytes.len() > crate::files::MAX_WRITE_BYTES {
            return Err(MutationError::invalid("file content exceeds write cap"));
        }
        let content = String::from_utf8(bytes)
            .map_err(|_| MutationError::invalid("file content must be valid UTF-8 text"))?;
        let root = self.server_root_for(server_id);
        let jail = crate::files::FileJail::open(&root).map_err(|e| {
            MutationError::new(e.status(), ErrorCode::InvalidInput, e.message().to_string())
        })?;
        jail.validate_write_text(path, &content).map_err(|e| {
            MutationError::new(e.status(), ErrorCode::InvalidInput, e.message().to_string())
        })?;
        let existed = jail.exists(path);
        let content_sha = sha256_hex(content.as_bytes());
        let key = format!("files:{server_id}:{path}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = json!({ "path": path, "exists": existed }).to_string();
        let after_json = json!({
            "path": path,
            "size_bytes": content.len(),
            "sha256": content_sha,
            "created": !existed,
            "revision": new_revision,
        })
        .to_string();
        let result = json!({
            "server_id": server_id,
            "path": path,
            "size_bytes": content.len(),
            "sha256": content_sha,
            "atomic": true,
            "created": !existed,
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
                StateMutation::WriteFile {
                    server_id: server_id.clone(),
                    path: path.to_string(),
                    content,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_server_properties_apply(
        &self,
        request: &ActionRequest,
        server_id: &str,
        content: Option<&str>,
        updates: &BTreeMap<String, Option<String>>,
        base_sha256: Option<&str>,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let base_sha = require_base_sha256(base_sha256)?;
        let base = self
            .resourcepacks
            .read_properties(server_id)
            .map_err(resourcepacks_error)?;
        if base.sha256 != base_sha {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "base_sha256 does not match the current server.properties",
            ));
        }
        if content.is_none() && updates.is_empty() {
            return Err(MutationError::invalid(
                "server.properties update requires content or updates",
            ));
        }
        if content.is_some() && !updates.is_empty() {
            return Err(MutationError::invalid(
                "provide either content or updates for server.properties",
            ));
        }
        let after_doc = if let Some(raw) = content {
            if raw.len() > 4 * 1024 * 1024 {
                return Err(MutationError::invalid(
                    "server.properties exceeds the 4 MiB cap",
                ));
            }
            if raw.contains('\0') {
                return Err(MutationError::invalid(
                    "server.properties content contains NUL bytes",
                ));
            }
            if raw
                .chars()
                .any(|c| c != '\r' && c != '\n' && c != '\t' && c.is_control())
            {
                return Err(MutationError::invalid(
                    "server.properties contains forbidden control characters",
                ));
            }
            resourcepacks::PropertiesDoc::parse(raw)
        } else {
            let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
            for (key, value) in updates {
                let key = resourcepacks::validate_property_key(key).map_err(resourcepacks_error)?;
                let normalized = match value {
                    Some(v) => Some(
                        resourcepacks::validate_property_value(&key, v)
                            .map_err(resourcepacks_error)?,
                    ),
                    None => None,
                };
                changes.insert(key, normalized);
            }
            base.doc.apply_changes(&changes)
        };
        let new_content = after_doc.render();
        if new_content.len() > 4 * 1024 * 1024 {
            return Err(MutationError::invalid(
                "server.properties exceeds the 4 MiB cap",
            ));
        }
        let state = self
            .resourcepacks
            .state(server_id)
            .map_err(resourcepacks_error)?;
        self.resourcepacks
            .validate_lockout_properties(server_id, &after_doc, &state)
            .map_err(resourcepacks_error)?;
        let new_sha = sha256_hex(new_content.as_bytes());
        let key = format!("config:{server_id}:server.properties");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let snapshot_id = resourcepacks::new_snapshot_id(now);
        let result = json!({
            "server_id": server_id,
            "file": "server.properties",
            "revision": new_revision,
            "base_sha256": base.sha256,
            "new_sha256": new_sha,
            "snapshot_id": snapshot_id,
            "diff_before": base.doc.redacted_text(),
            "diff_after": after_doc.redacted_text(),
        });
        Ok(PreparedAction {
            before_sha: base.sha256.clone(),
            after_sha: new_sha,
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::ApplyResourcepacks {
                    plan: ResourcepacksPlan::PropertiesApply {
                        server_id: server_id.to_string(),
                        content: new_content,
                        base_sha256: base.sha256,
                        snapshot_id,
                        reason: request.reason.clone().unwrap_or_default(),
                        new_revision,
                    },
                },
            ],
            diff_before: base.doc.redacted_text(),
            diff_after: after_doc.redacted_text(),
        })
    }

    fn prepare_mods_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        match &request.input {
            ActionInput::ModInstallCatalog {
                server_id,
                mod_id,
                sha256,
                content_b64,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                let provided = content_b64
                    .as_deref()
                    .map(mods::decode_upload_b64)
                    .transpose()
                    .map_err(mods_error)?;
                let package = self.load_catalog_package(mod_id, sha256, provided)?;
                self.prepare_mods_install(request, server_id, package, now)
            }
            ActionInput::ModUploadInstall {
                server_id,
                filename,
                content_b64,
                sha256,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                validate_upload_filename(filename).map_err(mods_error)?;
                let bytes = decode_upload_b64(content_b64).map_err(mods_error)?;
                if let Some(expected) = sha256.as_deref()
                    && !expected.trim().is_empty()
                {
                    if !mods::is_sha256_hex(expected.trim()) {
                        return Err(MutationError::invalid(
                            "sha256 must be an exact 64-hex digest",
                        ));
                    }
                    if sha256_hex(&bytes) != expected.trim().to_ascii_lowercase() {
                        return Err(MutationError::invalid("upload sha256 mismatch"));
                    }
                }
                let (_validated, package) =
                    build_package(bytes, ModProvenance::Untrusted).map_err(mods_error)?;
                self.prepare_mods_install(request, server_id, package, now)
            }
            ActionInput::ModUpdate {
                server_id,
                mod_id,
                sha256,
                content_b64,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                let canonical = mods::validate_mod_id(mod_id).map_err(mods_error)?;
                if self.mods.installed_mod(server_id, &canonical).is_none() {
                    return Err(MutationError::new(
                        404,
                        ErrorCode::NotFound,
                        "mod is not installed on this server",
                    ));
                }
                let provided = content_b64
                    .as_deref()
                    .map(mods::decode_upload_b64)
                    .transpose()
                    .map_err(mods_error)?;
                let package = self.load_catalog_package(&canonical, sha256, provided)?;
                if package.mod_id != canonical {
                    return Err(MutationError::invalid(
                        "update artifact manifest id does not match mod_id",
                    ));
                }
                self.prepare_mods_install(request, server_id, package, now)
            }
            ActionInput::ModEnable { server_id, mod_id } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                self.prepare_mods_toggle(request, server_id, mod_id, true, now)
            }
            ActionInput::ModDisable { server_id, mod_id } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                self.prepare_mods_toggle(request, server_id, mod_id, false, now)
            }
            ActionInput::ModRemove { server_id, mod_id } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                self.prepare_mods_remove(request, server_id, mod_id, now)
            }
            ActionInput::ModRollback {
                server_id,
                snapshot_id,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_mods_server_scope(target_scope, server_id)?;
                self.prepare_mods_rollback(request, server_id, snapshot_id, now)
            }
            ActionInput::ModFleetRollout {
                mod_id,
                sha256,
                targets,
                content_b64,
            } => {
                if !matches!(target_scope, TargetScope::Network) {
                    return Err(MutationError::invalid(
                        "fleet rollout requires a network/panel target",
                    ));
                }
                if targets.is_empty() || targets.len() > 32 {
                    return Err(MutationError::invalid(
                        "fleet rollout requires 1..=32 targets",
                    ));
                }
                let mut seen = std::collections::HashSet::new();
                for target in targets {
                    validate_server_id(target).map_err(mods_error)?;
                    if !seen.insert(target.clone()) {
                        return Err(MutationError::invalid(
                            "duplicate server in fleet rollout targets",
                        ));
                    }
                }
                let provided = content_b64
                    .as_deref()
                    .map(mods::decode_upload_b64)
                    .transpose()
                    .map_err(mods_error)?;
                let package = self.load_catalog_package(mod_id, sha256, provided)?;
                let key = "mods-fleet".to_string();
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let snapshot_map: Vec<(String, String, String)> = targets
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        (
                            t.clone(),
                            new_snapshot_id(now.saturating_add(i as u64)),
                            format!("rollout-{}-{}", request.idempotency_key, i),
                        )
                    })
                    .collect();
                let rollout_id = new_rollout_id(now);
                let before_json = json!({"rollouts": targets}).to_string();
                let after_json = json!({
                    "rollout_id": rollout_id,
                    "mod_id": package.mod_id,
                    "sha256": package.archive_sha256,
                    "targets": targets,
                    "canary": targets.first(),
                    "max_unavailable": 1,
                    "pending_restart": true,
                })
                .to_string();
                let plan = ModsPlan::FleetRollout {
                    package,
                    targets: targets.clone(),
                    snapshot_map,
                    rollout_id: rollout_id.clone(),
                    reason: request.reason.clone().unwrap_or_default(),
                };
                Ok(PreparedAction {
                    before_sha: sha256_hex(before_json.as_bytes()),
                    after_sha: sha256_hex(after_json.as_bytes()),
                    new_revision,
                    result: json!({
                        "rollout_id": rollout_id,
                        "mod_id": mod_id,
                        "sha256": sha256,
                        "targets": targets,
                        "canary": targets.first(),
                        "max_unavailable": 1,
                        "pending_restart": true,
                    }),
                    mutations: vec![
                        StateMutation::ApplyMods { plan },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: before_json,
                    diff_after: after_json,
                })
            }
            _ => Err(MutationError::invalid("not a mods action")),
        }
    }

    fn require_mods_server_scope(
        &self,
        target_scope: &TargetScope,
        server_id: &str,
    ) -> Result<(), MutationError> {
        match target_scope {
            TargetScope::Server {
                server_id: scope_server,
                ..
            } if scope_server == server_id => Ok(()),
            _ => Err(MutationError::invalid(
                "target scope mismatch for mods action",
            )),
        }
    }

    fn load_catalog_package(
        &self,
        mod_id: &str,
        sha256: &str,
        provided: Option<Vec<u8>>,
    ) -> Result<mods::ModPackage, MutationError> {
        if let Some(pinned) = self.mods.catalog_plugin(mod_id) {
            let plugin = self
                .mods
                .verify_catalog_entry(&pinned.id, sha256)
                .map_err(mods_error)?;
            let bytes = self
                .mods
                .load_catalog_artifact(&plugin, sha256, provided.as_deref())
                .map_err(mods_error)?;
            let (_validated, package) =
                build_package(bytes, ModProvenance::Catalog).map_err(mods_error)?;
            if package.mod_id != plugin.canonical_id {
                return Err(MutationError::invalid(
                    "artifact manifest id does not match pinned catalog entry",
                ));
            }
            return Ok(package);
        }
        let (project, release) = self
            .catalog
            .find_release(mod_id, sha256)
            .map_err(catalog_error)?;
        let bytes = self
            .catalog
            .fetch_release_artifact(&release, provided.as_deref())
            .map_err(catalog_error)?;
        let (_validated, package) =
            build_package(bytes, ModProvenance::Catalog).map_err(mods_error)?;
        if mods::canonical_mod_id(&package.mod_id) != mods::canonical_mod_id(&project.mod_id) {
            return Err(MutationError::invalid(
                "artifact manifest id does not match official catalog project",
            ));
        }
        Ok(package)
    }

    fn prepare_mods_install(
        &self,
        request: &ActionRequest,
        server_id: &str,
        package: mods::ModPackage,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let key = format!("mods:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let state = self.mods.server_state(server_id);
        let existing = state.mods.get(&package.mod_id).cloned();
        let enabled = existing.as_ref().map(|m| m.enabled).unwrap_or(true);
        let record = package.record(enabled, now, existing.as_ref());
        let snapshot_id = new_snapshot_id(now);
        let request_id = format!("install-{}", request.idempotency_key);
        let reason = request.reason.clone().unwrap_or_default();
        let mut after_mods = state.mods.clone();
        after_mods.insert(record.mod_id.clone(), record.clone());
        let pending = desired_active_map(&after_mods) != state.applied;
        let before_json = serde_json::to_string(&state.mods).unwrap_or_default();
        let after_json = serde_json::to_string(&after_mods).unwrap_or_default();
        let snapshot_id_out = snapshot_id.clone();
        let plan = ModsPlan::Install {
            server_id: server_id.to_string(),
            package,
            enabled,
            snapshot_id,
            request_id,
            reason,
        };
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result: json!({
                "server_id": server_id,
                "mod": record,
                "desired": desired_active_map(&after_mods),
                "applied": state.applied,
                "pending_restart": pending,
                "snapshot_id": snapshot_id_out,
            }),
            mutations: vec![
                StateMutation::ApplyMods { plan },
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_mods_toggle(
        &self,
        request: &ActionRequest,
        server_id: &str,
        mod_id: &str,
        enabled: bool,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let canonical = mods::validate_mod_id(mod_id).map_err(mods_error)?;
        let state = self.mods.server_state(server_id);
        let Some(existing) = state.mods.get(&canonical).cloned() else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "mod is not installed on this server",
            ));
        };
        let key = format!("mods:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let snapshot_id = new_snapshot_id(now);
        let mut after_mods = state.mods.clone();
        if let Some(record) = after_mods.get_mut(&canonical) {
            record.enabled = enabled;
            record.updated_at_ms = now;
        }
        let pending = desired_active_map(&after_mods) != state.applied;
        let before_json = serde_json::to_string(&state.mods).unwrap_or_default();
        let after_json = serde_json::to_string(&after_mods).unwrap_or_default();
        let snapshot_out = snapshot_id.clone();
        let plan = if enabled {
            ModsPlan::Toggle {
                server_id: server_id.to_string(),
                mod_id: canonical.clone(),
                enabled: true,
                snapshot_id,
                reason: request.reason.clone().unwrap_or_default(),
            }
        } else {
            ModsPlan::Toggle {
                server_id: server_id.to_string(),
                mod_id: canonical.clone(),
                enabled: false,
                snapshot_id,
                reason: request.reason.clone().unwrap_or_default(),
            }
        };
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result: json!({
                "server_id": server_id,
                "mod_id": canonical,
                "model": existing,
                "enabled": enabled,
                "desired": desired_active_map(&after_mods),
                "applied": state.applied,
                "pending_restart": pending,
                "snapshot_id": snapshot_out,
            }),
            mutations: vec![
                StateMutation::ApplyMods { plan },
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_mods_remove(
        &self,
        request: &ActionRequest,
        server_id: &str,
        mod_id: &str,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let canonical = mods::validate_mod_id(mod_id).map_err(mods_error)?;
        let state = self.mods.server_state(server_id);
        if !state.mods.contains_key(&canonical) {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "mod is not installed on this server",
            ));
        }
        let key = format!("mods:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let snapshot_id = new_snapshot_id(now);
        let mut after_mods = state.mods.clone();
        after_mods.remove(&canonical);
        let pending = desired_active_map(&after_mods) != state.applied;
        let before_json = serde_json::to_string(&state.mods).unwrap_or_default();
        let after_json = serde_json::to_string(&after_mods).unwrap_or_default();
        let snapshot_out = snapshot_id.clone();
        let plan = ModsPlan::Remove {
            server_id: server_id.to_string(),
            mod_id: canonical.clone(),
            snapshot_id,
            reason: request.reason.clone().unwrap_or_default(),
        };
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result: json!({
                "server_id": server_id,
                "mod_id": canonical,
                "desired": desired_active_map(&after_mods),
                "applied": state.applied,
                "pending_restart": pending,
                "snapshot_id": snapshot_out,
            }),
            mutations: vec![
                StateMutation::ApplyMods { plan },
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_mods_rollback(
        &self,
        request: &ActionRequest,
        server_id: &str,
        snapshot_id: &str,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let snapshot = self
            .mods
            .verify_snapshot(server_id, snapshot_id)
            .map_err(mods_error)?;
        let key = format!("mods:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let pre_snapshot_id = new_snapshot_id(now);
        let state = self.mods.server_state(server_id);
        let pending = desired_active_map(&snapshot.mods) != snapshot.applied;
        let before_json = serde_json::to_string(&state.mods).unwrap_or_default();
        let after_json = serde_json::to_string(&snapshot.mods).unwrap_or_default();
        let target_out = snapshot_id.to_string();
        let pre_out = pre_snapshot_id.clone();
        let plan = ModsPlan::Rollback {
            server_id: server_id.to_string(),
            target_snapshot_id: snapshot_id.to_string(),
            pre_snapshot_id,
            request_id: format!("rollback-{}", request.idempotency_key),
            reason: request.reason.clone().unwrap_or_default(),
        };
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result: json!({
                "server_id": server_id,
                "restored_snapshot_id": target_out,
                "snapshot_id": pre_out,
                "desired": desired_active_map(&snapshot.mods),
                "applied": snapshot.applied,
                "pending_restart": pending,
            }),
            mutations: vec![
                StateMutation::ApplyMods { plan },
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn require_datapacks_scope(
        &self,
        target_scope: &TargetScope,
        server_id: &str,
    ) -> Result<(), MutationError> {
        match target_scope {
            TargetScope::Server {
                server_id: scope_server,
                ..
            } if scope_server == server_id => Ok(()),
            _ => Err(MutationError::invalid(
                "target scope mismatch for datapacks action",
            )),
        }
    }

    fn finish_datapacks_prepared(
        &self,
        key: String,
        new_revision: u64,
        before: &WorldDatapacksState,
        after: &WorldDatapacksState,
        plan: DatapacksPlan,
        result: Value,
    ) -> PreparedAction {
        let before_json = serde_json::to_string(before).unwrap_or_default();
        let after_json = serde_json::to_string(after).unwrap_or_default();
        PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::ApplyDatapacks { plan },
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        }
    }

    fn prepare_datapacks_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        match &request.input {
            ActionInput::DatapackInstall {
                server_id,
                world_id,
                filename,
                content_b64,
                sha256,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let bytes = datapacks::decode_upload_b64(content_b64).map_err(datapacks_error)?;
                if let Some(expected) = sha256.as_deref()
                    && !expected.trim().is_empty()
                {
                    if !datapacks::is_sha256_hex(expected.trim()) {
                        return Err(MutationError::invalid(
                            "sha256 must be an exact 64-hex digest",
                        ));
                    }
                    if sha256_hex(&bytes) != expected.trim().to_ascii_lowercase() {
                        return Err(MutationError::invalid("upload sha256 mismatch"));
                    }
                }
                let validated = datapacks::validate_datapack_archive(filename, &bytes)
                    .map_err(datapacks_error)?;
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                let runtime = self.datapacks.runtime(server_id);
                let pending =
                    current.pending_restart || runtime.running || !runtime.hot_reload_supported;
                let existing = current.packs.get(&validated.pack_id);
                let enabled = existing.map(|p| p.enabled).unwrap_or(true);
                let record = validated.record(enabled, now, existing);
                let mut after = current.clone();
                after.packs.insert(record.pack_id.clone(), record.clone());
                if enabled {
                    if !after.order.contains(&record.pack_id) {
                        after.order.push(record.pack_id.clone());
                    }
                } else {
                    after.order.retain(|id| id != &record.pack_id);
                }
                after.revision = new_revision;
                after.pending_restart = pending;
                let snapshot_id = datapacks::new_snapshot_id(now);
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "pack_id": record.pack_id,
                    "filename": record.filename,
                    "pack_format": record.pack_format,
                    "description": record.description,
                    "sha256": record.sha256,
                    "enabled": record.enabled,
                    "pending_restart": pending,
                    "snapshot_id": snapshot_id,
                    "order": after.order,
                });
                let plan = DatapacksPlan::Install {
                    server_id: server_id.clone(),
                    world_id: world,
                    validated,
                    archive_bytes: bytes,
                    snapshot_id,
                    request_id: format!("datapack-{}", request.idempotency_key),
                    reason: request.reason.clone().unwrap_or_default(),
                    new_revision,
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            ActionInput::DatapackEnable {
                server_id,
                world_id,
                pack_id,
            }
            | ActionInput::DatapackDisable {
                server_id,
                world_id,
                pack_id,
            } => {
                let enable = matches!(&request.input, ActionInput::DatapackEnable { .. });
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let canonical = datapacks::canonical_pack_id(pack_id).map_err(datapacks_error)?;
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                if !current.packs.contains_key(&canonical) {
                    return Err(MutationError::new(
                        404,
                        ErrorCode::NotFound,
                        "datapack is not installed in this world",
                    ));
                }
                let runtime = self.datapacks.runtime(server_id);
                let pending =
                    current.pending_restart || runtime.running || !runtime.hot_reload_supported;
                let mut after = current.clone();
                if let Some(record) = after.packs.get_mut(&canonical) {
                    record.enabled = enable;
                    record.filename = if enable {
                        format!("{canonical}.zip")
                    } else {
                        format!("{canonical}.zip.disabled")
                    };
                    record.updated_at_ms = now;
                }
                if enable {
                    if !after.order.contains(&canonical) {
                        after.order.push(canonical.clone());
                    }
                } else {
                    after.order.retain(|id| id != &canonical);
                }
                after.revision = new_revision;
                after.pending_restart = pending;
                let snapshot_id = datapacks::new_snapshot_id(now);
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "pack_id": canonical,
                    "enabled": enable,
                    "pending_restart": pending,
                    "snapshot_id": snapshot_id,
                    "order": after.order,
                });
                let plan = if enable {
                    DatapacksPlan::Enable {
                        server_id: server_id.clone(),
                        world_id: world,
                        pack_id: canonical,
                        snapshot_id,
                        reason: request.reason.clone().unwrap_or_default(),
                        new_revision,
                    }
                } else {
                    DatapacksPlan::Disable {
                        server_id: server_id.clone(),
                        world_id: world,
                        pack_id: canonical,
                        snapshot_id,
                        reason: request.reason.clone().unwrap_or_default(),
                        new_revision,
                    }
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            ActionInput::DatapackReorder {
                server_id,
                world_id,
                order,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let desired: Vec<String> = order
                    .iter()
                    .map(|id| datapacks::canonical_pack_id(id))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(datapacks_error)?;
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                let current_set: std::collections::HashSet<&String> =
                    current.order.iter().collect();
                let desired_set: std::collections::HashSet<&String> = desired.iter().collect();
                if desired.len() != current.order.len() || current_set != desired_set {
                    return Err(MutationError::invalid(
                        "reorder must list every enabled datapack exactly once",
                    ));
                }
                let runtime = self.datapacks.runtime(server_id);
                let pending =
                    current.pending_restart || runtime.running || !runtime.hot_reload_supported;
                let mut after = current.clone();
                after.order = desired.clone();
                after.revision = new_revision;
                after.pending_restart = pending;
                let snapshot_id = datapacks::new_snapshot_id(now);
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "order": desired,
                    "pending_restart": pending,
                    "snapshot_id": snapshot_id,
                });
                let plan = DatapacksPlan::Reorder {
                    server_id: server_id.clone(),
                    world_id: world,
                    order: desired,
                    snapshot_id,
                    reason: request.reason.clone().unwrap_or_default(),
                    new_revision,
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            ActionInput::DatapackRemove {
                server_id,
                world_id,
                pack_id,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let canonical = datapacks::canonical_pack_id(pack_id).map_err(datapacks_error)?;
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                if !current.packs.contains_key(&canonical) {
                    return Err(MutationError::new(
                        404,
                        ErrorCode::NotFound,
                        "datapack is not installed in this world",
                    ));
                }
                let runtime = self.datapacks.runtime(server_id);
                let pending =
                    current.pending_restart || runtime.running || !runtime.hot_reload_supported;
                let mut after = current.clone();
                after.packs.remove(&canonical);
                after.order.retain(|id| id != &canonical);
                after.revision = new_revision;
                after.pending_restart = pending;
                let snapshot_id = datapacks::new_snapshot_id(now);
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "pack_id": canonical,
                    "pending_restart": pending,
                    "snapshot_id": snapshot_id,
                    "order": after.order,
                });
                let plan = DatapacksPlan::Remove {
                    server_id: server_id.clone(),
                    world_id: world,
                    pack_id: canonical,
                    snapshot_id,
                    reason: request.reason.clone().unwrap_or_default(),
                    new_revision,
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            ActionInput::DatapackRollback {
                server_id,
                world_id,
                snapshot_id,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let target = self
                    .datapacks
                    .verify_snapshot(server_id, &world, snapshot_id)
                    .map_err(datapacks_error)?;
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                let runtime = self.datapacks.runtime(server_id);
                let pending =
                    target.pending_restart || runtime.running || !runtime.hot_reload_supported;
                let pre_snapshot_id = datapacks::new_snapshot_id(now);
                let after = WorldDatapacksState {
                    server_id: server_id.clone(),
                    world_id: world.clone(),
                    revision: new_revision,
                    applied_revision: target.applied_revision.max(1),
                    pending_restart: pending,
                    order: target.order.clone(),
                    files: Vec::new(),
                    packs: target.packs.clone(),
                };
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "restored_snapshot_id": snapshot_id,
                    "snapshot_id": pre_snapshot_id,
                    "pending_restart": pending,
                    "order": after.order,
                });
                let plan = DatapacksPlan::Rollback {
                    server_id: server_id.clone(),
                    world_id: world,
                    target_snapshot_id: snapshot_id.clone(),
                    pre_snapshot_id,
                    request_id: format!("rollback-{}", request.idempotency_key),
                    reason: request.reason.clone().unwrap_or_default(),
                    new_revision,
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            ActionInput::DatapackReload {
                server_id,
                world_id,
            } => {
                validate_server_id(server_id).map_err(mods_error)?;
                self.require_datapacks_scope(target_scope, server_id)?;
                let world = datapacks::canonical_world_id(world_id).map_err(datapacks_error)?;
                let runtime = self.datapacks.runtime(server_id);
                if !runtime.hot_reload_supported {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "requires_restart: runtime probe reports hot reload is unsupported",
                    ));
                }
                let key = format!("datapacks:{server_id}:{world}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let current = self
                    .datapacks
                    .world_state(server_id, &world)
                    .map_err(datapacks_error)?;
                let mut after = current.clone();
                after.revision = new_revision;
                after.applied_revision = new_revision;
                after.pending_restart = false;
                let result = json!({
                    "server_id": server_id,
                    "world_id": world,
                    "reloaded": true,
                    "pending_restart": false,
                    "order": after.order,
                });
                let plan = DatapacksPlan::Reload {
                    server_id: server_id.clone(),
                    world_id: world,
                    reason: request.reason.clone().unwrap_or_default(),
                    new_revision,
                };
                Ok(self.finish_datapacks_prepared(
                    key,
                    new_revision,
                    &current,
                    &after,
                    plan,
                    result,
                ))
            }
            _ => Err(MutationError::invalid("not a datapacks action")),
        }
    }

    fn require_resourcepacks_scope(
        &self,
        target_scope: &TargetScope,
        server_id: &str,
    ) -> Result<(), MutationError> {
        match target_scope {
            TargetScope::Server {
                server_id: scope_server,
                ..
            } if scope_server == server_id => Ok(()),
            _ => Err(MutationError::invalid(
                "target scope mismatch for resourcepacks action",
            )),
        }
    }

    fn prepare_resourcepacks_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        match &request.input {
            ActionInput::ResourcePackUpload {
                server_id,
                filename,
                content_b64,
                sha256,
                base_sha256,
            } => {
                resourcepacks::validate_server_id(server_id).map_err(resourcepacks_error)?;
                self.require_resourcepacks_scope(target_scope, server_id)?;
                let base_sha = require_base_sha256(base_sha256.as_deref())?;
                let bytes =
                    resourcepacks::decode_upload_b64(content_b64).map_err(resourcepacks_error)?;
                if let Some(expected) = sha256.as_deref()
                    && !expected.trim().is_empty()
                {
                    if !resourcepacks::is_sha256_hex(expected.trim()) {
                        return Err(MutationError::invalid(
                            "sha256 must be an exact 64-hex digest",
                        ));
                    }
                    if sha256_hex(&bytes) != expected.trim().to_ascii_lowercase() {
                        return Err(MutationError::invalid("upload sha256 mismatch"));
                    }
                }
                let validated = resourcepacks::validate_resource_pack_archive(filename, &bytes)
                    .map_err(resourcepacks_error)?;
                let current = self
                    .resourcepacks
                    .state(server_id)
                    .map_err(resourcepacks_error)?;
                let props = self
                    .resourcepacks
                    .read_properties(server_id)
                    .map_err(resourcepacks_error)?;
                if base_sha != current.state_sha256() && base_sha != props.sha256 {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "base_sha256 does not match the current resource pack state",
                    ));
                }
                let key = format!("resourcepacks:{server_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let version_id = resourcepacks::new_version_id(now);
                let version = ResourcePackVersion {
                    version_id: version_id.clone(),
                    filename: validated.filename.clone(),
                    sha1: validated.sha1.clone(),
                    sha256: validated.sha256.clone(),
                    size_bytes: validated.size_bytes,
                    pack_format: validated.pack_format,
                    description: validated.description.clone(),
                    entry_count: validated.entry_count,
                    created_at_ms: now,
                };
                let mut after = current.clone();
                after.versions.insert(version_id.clone(), version.clone());
                after.revision = new_revision;
                let before_json = serde_json::to_string(&current).unwrap_or_default();
                let after_json = serde_json::to_string(&after).unwrap_or_default();
                let result = json!({
                    "server_id": server_id,
                    "version_id": version_id,
                    "filename": version.filename,
                    "sha1": version.sha1,
                    "sha256": version.sha256,
                    "size_bytes": version.size_bytes,
                    "pack_format": version.pack_format,
                    "description": version.description,
                    "entry_count": version.entry_count,
                    "revision": new_revision,
                });
                Ok(PreparedAction {
                    before_sha: current.state_sha256(),
                    after_sha: after.state_sha256(),
                    new_revision,
                    result,
                    mutations: vec![
                        StateMutation::ApplyResourcepacks {
                            plan: ResourcepacksPlan::Upload {
                                server_id: server_id.clone(),
                                version,
                                archive_bytes: bytes,
                                new_revision,
                            },
                        },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: before_json,
                    diff_after: after_json,
                })
            }
            ActionInput::ResourcePackActivate {
                server_id,
                version_id,
                prompt,
                require_resource_pack,
                base_sha256,
            } => {
                resourcepacks::validate_server_id(server_id).map_err(resourcepacks_error)?;
                self.require_resourcepacks_scope(target_scope, server_id)?;
                let base_sha = require_base_sha256(base_sha256.as_deref())?;
                let (base, after_doc, mut after_state, version) = self
                    .resourcepacks
                    .compute_activate(
                        server_id,
                        version_id,
                        prompt.as_deref(),
                        *require_resource_pack,
                        &base_sha,
                    )
                    .map_err(resourcepacks_error)?;
                let key = format!("resourcepacks:{server_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                after_state.revision = new_revision;
                let after_text = after_doc.render();
                let new_sha = sha256_hex(after_text.as_bytes());
                let snapshot_id = resourcepacks::new_snapshot_id(now);
                let changes = properties_changes(
                    &base.doc,
                    &after_doc,
                    prompt.is_some(),
                    require_resource_pack.is_some(),
                );
                let result = json!({
                    "server_id": server_id,
                    "version_id": version_id,
                    "resource_pack_url": format!(
                        "{}/resource-packs/{}/download",
                        self.resourcepacks.public_origin(),
                        version_id
                    ),
                    "resource_pack_sha1": version.sha1,
                    "revision": new_revision,
                    "snapshot_id": snapshot_id,
                    "before_sha256": base.sha256,
                    "after_sha256": new_sha,
                    "changes": changes,
                    "diff_before": base.doc.redacted_text(),
                    "diff_after": after_doc.redacted_text(),
                });
                Ok(PreparedAction {
                    before_sha: base.sha256.clone(),
                    after_sha: new_sha,
                    new_revision,
                    result,
                    mutations: vec![
                        StateMutation::ApplyResourcepacks {
                            plan: ResourcepacksPlan::Activate {
                                server_id: server_id.clone(),
                                version_id: version_id.clone(),
                                prompt: prompt.clone(),
                                require_resource_pack: *require_resource_pack,
                                base_sha256: base_sha,
                                snapshot_id,
                                reason: request.reason.clone().unwrap_or_default(),
                                new_revision,
                            },
                        },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: base.doc.redacted_text(),
                    diff_after: after_doc.redacted_text(),
                })
            }
            ActionInput::ResourcePackExternalUrlSet {
                server_id,
                url,
                sha1,
                prompt,
                require_resource_pack,
                base_sha256,
            } => {
                resourcepacks::validate_server_id(server_id).map_err(resourcepacks_error)?;
                self.require_resourcepacks_scope(target_scope, server_id)?;
                let base_sha = require_base_sha256(base_sha256.as_deref())?;
                let (base, after_doc, mut after_state, external) = self
                    .resourcepacks
                    .compute_external(
                        server_id,
                        url,
                        sha1.as_deref(),
                        prompt.as_deref(),
                        *require_resource_pack,
                        &base_sha,
                    )
                    .map_err(resourcepacks_error)?;
                let key = format!("resourcepacks:{server_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                after_state.revision = new_revision;
                let after_text = after_doc.render();
                let new_sha = sha256_hex(after_text.as_bytes());
                let snapshot_id = resourcepacks::new_snapshot_id(now);
                let changes = properties_changes(
                    &base.doc,
                    &after_doc,
                    prompt.is_some(),
                    require_resource_pack.is_some(),
                );
                let result = json!({
                    "server_id": server_id,
                    "url": external.url,
                    "sha1": external.sha1,
                    "verified": external.verified,
                    "revision": new_revision,
                    "snapshot_id": snapshot_id,
                    "before_sha256": base.sha256,
                    "after_sha256": new_sha,
                    "changes": changes,
                    "diff_before": base.doc.redacted_text(),
                    "diff_after": after_doc.redacted_text(),
                });
                Ok(PreparedAction {
                    before_sha: base.sha256.clone(),
                    after_sha: new_sha,
                    new_revision,
                    result,
                    mutations: vec![
                        StateMutation::ApplyResourcepacks {
                            plan: ResourcepacksPlan::ExternalUrlSet {
                                server_id: server_id.clone(),
                                external,
                                base_sha256: base_sha,
                                snapshot_id,
                                reason: request.reason.clone().unwrap_or_default(),
                                new_revision,
                            },
                        },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: base.doc.redacted_text(),
                    diff_after: after_doc.redacted_text(),
                })
            }
            ActionInput::ResourcePackRemove {
                server_id,
                version_id,
                base_sha256,
            } => {
                resourcepacks::validate_server_id(server_id).map_err(resourcepacks_error)?;
                self.require_resourcepacks_scope(target_scope, server_id)?;
                let base_sha = require_base_sha256(base_sha256.as_deref())?;
                let current = self
                    .resourcepacks
                    .state(server_id)
                    .map_err(resourcepacks_error)?;
                let props = self
                    .resourcepacks
                    .read_properties(server_id)
                    .map_err(resourcepacks_error)?;
                if base_sha != current.state_sha256() && base_sha != props.sha256 {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "base_sha256 does not match the current resource pack state",
                    ));
                }
                resourcepacks::validate_version_id(version_id).map_err(resourcepacks_error)?;
                if !current.versions.contains_key(version_id) {
                    return Err(MutationError::new(
                        404,
                        ErrorCode::NotFound,
                        "resource pack version not found",
                    ));
                }
                if current.active_version_id.as_deref() == Some(version_id.as_str()) {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "cannot delete the currently active resource pack version; point server.properties elsewhere first",
                    ));
                }
                if let Some(url) = props.doc.get("resource-pack")
                    && url.contains(&format!("/resource-packs/{version_id}/download"))
                {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "cannot delete a resource pack version referenced by server.properties",
                    ));
                }
                let key = format!("resourcepacks:{server_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let mut after = current.clone();
                after.versions.remove(version_id);
                after.revision = new_revision;
                let result = json!({
                    "server_id": server_id,
                    "version_id": version_id,
                    "revision": new_revision,
                });
                Ok(PreparedAction {
                    before_sha: current.state_sha256(),
                    after_sha: after.state_sha256(),
                    new_revision,
                    result,
                    mutations: vec![
                        StateMutation::ApplyResourcepacks {
                            plan: ResourcepacksPlan::Remove {
                                server_id: server_id.clone(),
                                version_id: version_id.clone(),
                                new_revision,
                            },
                        },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: serde_json::to_string(&current).unwrap_or_default(),
                    diff_after: serde_json::to_string(&after).unwrap_or_default(),
                })
            }
            ActionInput::ResourcePackRollback {
                server_id,
                snapshot_id,
                base_sha256,
            } => {
                resourcepacks::validate_server_id(server_id).map_err(resourcepacks_error)?;
                self.require_resourcepacks_scope(target_scope, server_id)?;
                let base_sha = require_base_sha256(base_sha256.as_deref())?;
                let (base, restored_doc, mut after_state, _record, _bytes) = self
                    .resourcepacks
                    .compute_rollback(server_id, snapshot_id, &base_sha)
                    .map_err(resourcepacks_error)?;
                let key = format!("resourcepacks:{server_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                after_state.revision = new_revision;
                let pre_snapshot_id = resourcepacks::new_snapshot_id(now);
                let restored_text = restored_doc.render();
                let new_sha = sha256_hex(restored_text.as_bytes());
                let result = json!({
                    "server_id": server_id,
                    "restored_snapshot_id": snapshot_id,
                    "snapshot_id": pre_snapshot_id,
                    "revision": new_revision,
                    "before_sha256": base.sha256,
                    "after_sha256": new_sha,
                    "diff_before": base.doc.redacted_text(),
                    "diff_after": restored_doc.redacted_text(),
                });
                Ok(PreparedAction {
                    before_sha: base.sha256.clone(),
                    after_sha: new_sha,
                    new_revision,
                    result,
                    mutations: vec![
                        StateMutation::ApplyResourcepacks {
                            plan: ResourcepacksPlan::Rollback {
                                server_id: server_id.clone(),
                                snapshot_id: snapshot_id.clone(),
                                pre_snapshot_id,
                                base_sha256: base_sha,
                                reason: request.reason.clone().unwrap_or_default(),
                                new_revision,
                            },
                        },
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                    ],
                    diff_before: base.doc.redacted_text(),
                    diff_after: restored_doc.redacted_text(),
                })
            }
            _ => Err(MutationError::invalid("not a resourcepacks action")),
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
        if let Some(supervisor) = &self.supervisor {
            supervisor
                .preflight_lifecycle(server_id, op)
                .map_err(map_supervisor_error)?;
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
            StateMutation::SupervisorLifecycle {
                server_id: server_id.to_string(),
                op,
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
            let id = format!("b-{}", make_uuidv7(now));
            let snap = self.snapshot_world(&server_id, now)?;
            let record = BackupRecord {
                backup_id: id.clone(),
                server_id: server_id.clone(),
                label: Some(format!("cron:{}", updated.name)),
                manifest_sha256: snap.manifest_sha256,
                archive_sha256: snap.archive_sha256,
                size_bytes: snap.size_bytes,
                created_at_ms: now,
                status: "available".into(),
                restored_at_ms: None,
                pinned: false,
            };
            backup_id = Some(id.clone());
            mutations.push(StateMutation::WriteBackupArchive {
                server_id: server_id.clone(),
                backup_id: id,
                manifest_json: snap.manifest_json,
                files: snap.files,
            });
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

    fn snapshot_world(&self, server_id: &str, now: u64) -> Result<BackupSnapshot, MutationError> {
        let dir = canonical_backup_root(&self.server_root_for(server_id), server_id)
            .map_err(MutationError::invalid)?;
        let excluded =
            panel_excluded_rel_paths(&dir, &self.files_root, self.panel_data_dir.as_deref());
        let save_on_owed = match &self.supervisor {
            Some(supervisor) => supervisor
                .begin_backup(server_id)
                .map_err(map_supervisor_error)?,
            None => false,
        };
        let collected = collect_backup_entries(&dir, &excluded);
        if let Some(supervisor) = &self.supervisor {
            let end = supervisor.end_backup(server_id, save_on_owed);
            if collected.is_ok()
                && let Err(e) = end
            {
                return Err(map_supervisor_error(e));
            }
        }
        let (entries, files) = collected.map_err(|e| {
            if e.contains("cap") {
                MutationError::new(400, ErrorCode::CapExceeded, e)
            } else {
                MutationError::invalid(e)
            }
        })?;
        let file_count = entries.len();
        let size_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
        let archive_sha256 = compute_backup_archive_sha(&entries);
        let (manifest_json, manifest_sha256) = build_backup_manifest(server_id, now, entries)?;
        Ok(BackupSnapshot {
            files,
            manifest_json,
            manifest_sha256,
            archive_sha256,
            size_bytes,
            file_count,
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
        let snap = self.snapshot_world(server_id, now)?;
        let record = BackupRecord {
            backup_id: id.clone(),
            server_id: server_id.to_string(),
            label: label.map(str::to_string),
            manifest_sha256: snap.manifest_sha256.clone(),
            archive_sha256: snap.archive_sha256.clone(),
            size_bytes: snap.size_bytes,
            created_at_ms: now,
            status: "available".into(),
            restored_at_ms: None,
            pinned: false,
        };
        let after_json = serde_json::to_string(&record).unwrap_or_default();
        let result = json!({
            "backup_id": id,
            "server_id": server_id,
            "manifest_sha256": snap.manifest_sha256,
            "archive_sha256": snap.archive_sha256,
            "file_count": snap.file_count,
            "size_bytes": snap.size_bytes,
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
                StateMutation::WriteBackupArchive {
                    server_id: server_id.to_string(),
                    backup_id: id,
                    manifest_json: snap.manifest_json,
                    files: snap.files,
                },
                StateMutation::PutBackup { backup: record },
            ],
            diff_before: "[]".into(),
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_backup_restore(
        &self,
        request: &ActionRequest,
        server_id: &str,
        backup_id: &str,
        confirm_sha256: &str,
        preview_id: Option<&str>,
        preview_sha256: Option<&str>,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let token = self.validate_preview_token(
            PreviewKind::BackupRestore,
            preview_id,
            preview_sha256,
            server_id,
            Some(backup_id),
            now,
        )?;
        if token.expected_revision != request.expected_revision {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview expected_revision does not match the action revision",
            ));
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
        verify_backup_archive(&self.files_root, server_id, &backup)?;
        let pre_snapshot_id = format!("pre-restore-{}", make_uuidv7(now));
        let key = format!("backups:{server_id}");
        let before_json = serde_json::to_string(&backup).unwrap_or_default();
        let current_revision = self.revisions.get(&key).copied().unwrap_or(1);
        let fingerprint = sha256_hex(format!("{before_json}|{current_revision}").as_bytes());
        if fingerprint != token.state_fingerprint {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "backup state changed since preview; create a new preview",
            ));
        }
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let mut restored = backup.clone();
        restored.status = "restored".into();
        restored.restored_at_ms = Some(now);
        let after_json = serde_json::to_string(&restored).unwrap_or_default();
        let evidence_body = after_json.as_bytes().to_vec();
        let (evidence, _) = make_evidence(
            make_uuidv7(now),
            EvidenceKind::BackupManifest,
            server_id,
            &evidence_body,
            "application/json",
            now,
        );
        let result = json!({
            "server_id": server_id,
            "backup_id": backup_id,
            "manifest_sha256": backup.manifest_sha256,
            "preview_id": token.preview_id,
            "preview_sha256": token.preview_sha256,
            "affected_count": token.affected_count,
            "restored": true,
            "revision": new_revision,
            "phases": ["stop", "verify_sha256", "swap", "start"],
            "verified_sha256": backup.manifest_sha256,
            "pre_change_snapshot_id": pre_snapshot_id,
            "evidence": evidence,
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
                StateMutation::RestoreBackupArchive {
                    server_id: server_id.to_string(),
                    backup_id: backup_id.to_string(),
                    pre_snapshot_id,
                    manifest_sha256: backup.manifest_sha256.clone(),
                },
                StateMutation::PutEvidence {
                    evidence,
                    body: evidence_body,
                },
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
        if backup.pinned {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "pinned backup must be unpinned before deletion",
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

    #[allow(clippy::too_many_arguments)]
    fn prepare_backup_pin(
        &self,
        request: &ActionRequest,
        server_id: &str,
        backup_id: &str,
        pinned: bool,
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
        let mut updated = backup.clone();
        updated.pinned = pinned;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "server_id": server_id,
            "backup_id": backup_id,
            "pinned": pinned,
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
                StateMutation::PutBackup { backup: updated },
            ],
            diff_before: before_json,
            diff_after: after_json,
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

    fn evidence_ref_for_id(store: &Store, evidence_id: &str) -> Result<EvidenceRef, MutationError> {
        let record = store
            .verify_evidence(evidence_id)
            .map_err(|e| MutationError::new(404, ErrorCode::NotFound, e))?;
        let kind = evidence_kind_from_str(&record.kind);
        let server_id = record.server_id.clone();
        Ok(EvidenceRef {
            id: record.id.clone(),
            kind,
            source: EvidenceSource {
                server_id,
                node_id: Some("pc-fixe".into()),
                plugin_id: Some("sunrise-panel".into()),
            },
            collected_at_ms: record.created_at_ms,
            sha256: record.sha256,
            size_bytes: record.size_bytes,
            media_type: record.media_type,
            viewer_href: format!("/evidence/{}", record.id),
            redactions: Vec::new(),
        })
    }

    fn require_target_report(
        request: &ActionRequest,
        report_id: &str,
    ) -> Result<(), MutationError> {
        match &request.target {
            ActionTarget::Report { report_id: target } if target == report_id => Ok(()),
            ActionTarget::Panel => Ok(()),
            ActionTarget::Report { .. } => Err(MutationError::invalid("target report mismatch")),
            _ => Err(MutationError::invalid(
                "report action requires a report target",
            )),
        }
    }

    fn prepare_report_claim(
        &self,
        request: &ActionRequest,
        report_id: &str,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        Self::require_target_report(request, report_id)?;
        let Some(existing) = self.reports.get(report_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "report not found",
            ));
        };
        let key = format!("report:{report_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        if existing.state == ReportState::Closed {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "closed report is immutable",
            ));
        }
        if existing.state != ReportState::New {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "report is already claimed or escalated",
            ));
        }
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        updated.state = ReportState::Claimed;
        updated.assigned_to = Some(principal.actor_id.clone());
        updated.first_response_at_ms = Some(updated.first_response_at_ms.unwrap_or(now));
        updated.updated_at_ms = now;
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "report_id": report_id,
            "state": updated.state.as_str(),
            "assigned_to": updated.assigned_to,
            "first_response_at_ms": updated.first_response_at_ms,
            "revision": new_revision,
            "sla": updated.sla(now),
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
                StateMutation::PutReport {
                    report: Box::new(updated),
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_report_close(
        &self,
        request: &ActionRequest,
        report_id: &str,
        disposition: ReportDisposition,
        reason: Option<&str>,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        Self::require_target_report(request, report_id)?;
        let Some(existing) = self.reports.get(report_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "report not found",
            ));
        };
        let key = format!("report:{report_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        if existing.state == ReportState::Closed {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "closed report is immutable",
            ));
        }
        let close_reason = reason.unwrap_or_default().trim().to_string();
        if close_reason.is_empty() {
            return Err(MutationError::new(
                400,
                ErrorCode::ReasonRequired,
                "closing a report requires a reason",
            ));
        }
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        updated.state = ReportState::Closed;
        updated.disposition = Some(disposition);
        updated.close_reason = Some(close_reason.clone());
        updated.first_response_at_ms = Some(updated.first_response_at_ms.unwrap_or(now));
        updated.closed_at_ms = Some(now);
        updated.updated_at_ms = now;
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "report_id": report_id,
            "state": updated.state.as_str(),
            "disposition": disposition,
            "reason": close_reason,
            "closed_at_ms": now,
            "revision": new_revision,
            "sla": updated.sla(now),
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
                StateMutation::PutReport {
                    report: Box::new(updated),
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_report_escalate(
        &self,
        request: &ActionRequest,
        report_id: &str,
        note: Option<&str>,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        Self::require_target_report(request, report_id)?;
        let Some(existing) = self.reports.get(report_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "report not found",
            ));
        };
        let key = format!("report:{report_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let note = match note {
            Some(n) => Some(validate_note(n, 1024).map_err(MutationError::invalid)?),
            None => None,
        };
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        let was_closed = updated.state == ReportState::Closed;
        if !was_closed {
            updated.state = ReportState::Escalated;
        }
        updated.escalated_to = Some("senior_staff".into());
        updated.first_response_at_ms = Some(updated.first_response_at_ms.unwrap_or(now));
        if let Some(n) = &note {
            updated.comments.push(ReportComment {
                id: make_uuidv7(now),
                actor_id: principal.actor_id.clone(),
                body: n.clone(),
                created_at_ms: now,
            });
        }
        updated.updated_at_ms = now;
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "report_id": report_id,
            "state": updated.state.as_str(),
            "escalated_to": updated.escalated_to,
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
                StateMutation::PutReport {
                    report: Box::new(updated),
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_report_comment(
        &self,
        request: &ActionRequest,
        report_id: &str,
        comment: &str,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        Self::require_target_report(request, report_id)?;
        let Some(existing) = self.reports.get(report_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "report not found",
            ));
        };
        let body = validate_note(comment, 1024).map_err(MutationError::invalid)?;
        let key = format!("report:{report_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        let comment_id = make_uuidv7(now);
        updated.comments.push(ReportComment {
            id: comment_id.clone(),
            actor_id: principal.actor_id.clone(),
            body,
            created_at_ms: now,
        });
        updated.updated_at_ms = now;
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "report_id": report_id,
            "comment_id": comment_id,
            "comment_count": updated.comments.len(),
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
                StateMutation::PutReport {
                    report: Box::new(updated),
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_anticheat_decision(
        &self,
        store: &Store,
        request: &ActionRequest,
        target_scope: &TargetScope,
        item_id: &str,
        decision: AnticheatVerdict,
        evidence_ids: &[String],
        note: Option<&str>,
        reason: Option<&str>,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let scoped_server = match target_scope {
            TargetScope::Server { server_id, .. } => Some(server_id.as_str()),
            _ => None,
        };
        let groups = self.anticheat_groups();
        let group = groups.iter().find(|g| {
            g.group_key == item_id
                || self.anticheat_violations.iter().any(|v| {
                    v.id == item_id
                        && anticheat_group_key(&v.server_id, &v.suspect_id, &v.check) == g.group_key
                })
        });
        let Some(group) = group else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "anticheat item or group not found",
            ));
        };
        if let Some(server_id) = scoped_server
            && group.server_id != server_id
        {
            return Err(MutationError::new(
                403,
                ErrorCode::Forbidden,
                "anticheat group belongs to another server",
            ));
        }
        let note = match note {
            Some(n) => Some(validate_note(n, 2048).map_err(MutationError::invalid)?),
            None => None,
        };
        let mut attached = Vec::new();
        for id in evidence_ids {
            if id.len() > 128 {
                return Err(MutationError::invalid("invalid evidence_id"));
            }
            let ev = Self::evidence_ref_for_id(store, id)?;
            if ev.source.server_id.as_deref() != Some(group.server_id.as_str()) {
                return Err(MutationError::new(
                    403,
                    ErrorCode::Forbidden,
                    "evidence belongs to another server",
                ));
            }
            if !attached.iter().any(|e: &EvidenceRef| e.id == ev.id) {
                attached.push(ev);
            }
        }
        let key = format!("anticheat:{}", group.group_key);
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(&self.anticheat_decisions.get(&group.group_key))
            .unwrap_or_default();
        let record = AnticheatDecisionRecord {
            group_key: group.group_key.clone(),
            suspect_id: group.suspect_id.clone(),
            check: group.check.clone(),
            verdict: decision,
            reason: reason.map(str::to_string),
            note,
            reviewer_id: principal.actor_id.clone(),
            evidence: attached,
            revision: new_revision,
            decided_at_ms: now,
        };
        let after_json = serde_json::to_string(&record).unwrap_or_default();
        let result = json!({
            "group_key": group.group_key,
            "suspect_id": group.suspect_id,
            "check": group.check,
            "verdict": decision.as_str(),
            "reviewer_id": principal.actor_id,
            "revision": new_revision,
            "auto_ban": false,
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
                StateMutation::PutAnticheatDecision { record },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_economy_case_create(
        &self,
        store: &Store,
        request: &ActionRequest,
        subject_player_id: &str,
        evidence_ids: &[String],
        title: Option<&str>,
        anomaly_ids: &[String],
        note: Option<&str>,
        linked_report_ids: &[String],
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if subject_player_id.trim().is_empty() || subject_player_id.len() > 128 {
            return Err(MutationError::invalid("invalid subject_player_id"));
        }
        if let ActionTarget::Player {
            player_id: target, ..
        } = &request.target
            && target != subject_player_id
        {
            return Err(MutationError::invalid("target player mismatch"));
        }
        let mut anomaly_ids = anomaly_ids.to_vec();
        anomaly_ids.sort();
        anomaly_ids.dedup();
        for id in &anomaly_ids {
            if !self.economy.anomalies.iter().any(|a| a.anomaly_id == *id) {
                return Err(MutationError::new(
                    404,
                    ErrorCode::NotFound,
                    "economy anomaly not found",
                ));
            }
        }
        let mut ids = evidence_ids.to_vec();
        if ids.is_empty() {
            for a in &self.economy.anomalies {
                if anomaly_ids.contains(&a.anomaly_id) {
                    ids.push(a.evidence.id.clone());
                }
            }
        }
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            return Err(MutationError::invalid(
                "an economy case requires linked evidence or anomaly_ids",
            ));
        }
        if ids.len() > 32 {
            return Err(MutationError::invalid("too many evidence refs"));
        }
        let mut evidence = Vec::new();
        for id in &ids {
            evidence.push(Self::evidence_ref_for_id(store, id)?);
        }
        let mut report_ids = linked_report_ids.to_vec();
        report_ids.sort();
        report_ids.dedup();
        for rid in &report_ids {
            if !self.reports.contains_key(rid) {
                return Err(MutationError::new(
                    404,
                    ErrorCode::NotFound,
                    "linked report not found",
                ));
            }
        }
        let note = match note {
            Some(n) => Some(
                validate_note(n, crate::e1e::MAX_CASE_NOTE_BYTES)
                    .map_err(MutationError::invalid)?,
            ),
            None => None,
        };
        let title = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| clean_text(t, 128))
            .unwrap_or_else(|| format!("Economy case for {subject_player_id}"));
        let case_id = format!("case-{}", make_uuidv7(now));
        let key = format!("economy_case:{case_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let mut notes = Vec::new();
        if let Some(n) = note {
            notes.push(CaseNote {
                actor_id: principal.actor_id.clone(),
                body: n,
                created_at_ms: now,
            });
        }
        let case = EconomyCase {
            case_id: case_id.clone(),
            title,
            subject_player_id: subject_player_id.to_string(),
            status: EconomyCaseStatus::Open,
            owner: Some(principal.actor_id.clone()),
            notes,
            evidence,
            linked_report_ids: report_ids,
            linked_players: vec![subject_player_id.to_string()],
            linked_anomaly_ids: anomaly_ids.clone(),
            conclusion: None,
            revision: new_revision,
            created_at_ms: now,
            updated_at_ms: now,
            created_by: principal.actor_id.clone(),
        };
        let after_json = serde_json::to_string(&case).unwrap_or_default();
        let result = json!({
            "case_id": case_id,
            "subject_player_id": subject_player_id,
            "status": case.status.as_str(),
            "linked_anomaly_ids": anomaly_ids,
            "linked_evidence_ids": ids,
            "revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(b"{}"),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PutEconomyCase { case },
            ],
            diff_before: "{}".into(),
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_economy_case_update(
        &self,
        store: &Store,
        request: &ActionRequest,
        case_id: &str,
        status: Option<EconomyCaseStatus>,
        note: Option<&str>,
        conclusion: Option<&str>,
        evidence_ids: &[String],
        owner: Option<&str>,
        linked_report_ids: &[String],
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let ActionTarget::Case { case_id: target } = &request.target
            && target != case_id
        {
            return Err(MutationError::invalid("target case mismatch"));
        }
        let Some(existing) = self.economy.cases.get(case_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "economy case not found",
            ));
        };
        let key = format!("economy_case:{case_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        if existing.status == EconomyCaseStatus::Closed {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "closed economy case is immutable",
            ));
        }
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        if let Some(s) = status {
            updated.status = s;
        }
        if let Some(n) = note {
            let body = validate_note(n, crate::e1e::MAX_CASE_NOTE_BYTES)
                .map_err(MutationError::invalid)?;
            updated.notes.push(CaseNote {
                actor_id: principal.actor_id.clone(),
                body,
                created_at_ms: now,
            });
        }
        if let Some(c) = conclusion {
            let c = validate_note(c, crate::e1e::MAX_CASE_NOTE_BYTES)
                .map_err(MutationError::invalid)?;
            updated.conclusion = Some(c);
        }
        if let Some(o) = owner {
            let o = o.trim();
            if o.is_empty() || o.len() > 128 || o.chars().any(|c| c.is_control()) {
                return Err(MutationError::invalid("invalid owner"));
            }
            updated.owner = Some(o.to_string());
        }
        for id in evidence_ids {
            let ev = Self::evidence_ref_for_id(store, id)?;
            if !updated.evidence.iter().any(|e| e.id == ev.id) {
                updated.evidence.push(ev);
            }
        }
        for rid in linked_report_ids {
            if !self.reports.contains_key(rid) {
                return Err(MutationError::new(
                    404,
                    ErrorCode::NotFound,
                    "linked report not found",
                ));
            }
            if !updated.linked_report_ids.contains(rid) {
                updated.linked_report_ids.push(rid.clone());
            }
        }
        updated.updated_at_ms = now;
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "case_id": case_id,
            "status": updated.status.as_str(),
            "revision": new_revision,
            "note_count": updated.notes.len(),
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
                StateMutation::PutEconomyCase { case: updated },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_player_ip_unmask(
        &self,
        request: &ActionRequest,
        server_id: &str,
        player_id: &str,
        principal: &Principal,
        reason: Option<&str>,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if server_id.is_empty() || server_id.len() > 64 || server_id.chars().any(|c| c.is_control())
        {
            return Err(MutationError::invalid("invalid server_id"));
        }
        if player_id.is_empty()
            || player_id.len() > 128
            || player_id.chars().any(|c| c.is_control())
        {
            return Err(MutationError::invalid("invalid player_id"));
        }
        match &request.target {
            ActionTarget::Player {
                server_id: s,
                player_id: p,
            } if s == server_id && p == player_id => {}
            ActionTarget::Panel => {}
            _ => {
                return Err(MutationError::invalid(
                    "unmask requires a matching player target",
                ));
            }
        }
        let key = format!("player_unmask:{server_id}:{player_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let ip = crate::e1e::unmask_ip_for(player_id, crate::e1e::masked_ip_for_player(player_id));
        let masked_ip = crate::e1e::masked_ip_for_player(player_id);
        let prior = self.unmask_records.get(&format!("{server_id}:{player_id}"));
        let before_json = match prior {
            Some(r) => json!({
                "server_id": r.server_id,
                "player_id": r.player_id,
                "ip_masked": masked_ip,
                "ip_sha256": sha256_hex(r.ip.as_bytes()),
                "actor_id": r.actor_id,
                "reason": r.reason,
                "unmasked_at_ms": r.unmasked_at_ms,
                "audit_event_id": r.audit_event_id,
            })
            .to_string(),
            None => "null".into(),
        };
        let record = UnmaskRecord {
            server_id: server_id.to_string(),
            player_id: player_id.to_string(),
            ip: ip.clone(),
            actor_id: principal.actor_id.clone(),
            reason: reason.unwrap_or_default().to_string(),
            unmasked_at_ms: now,
            audit_event_id: String::new(),
        };
        let after_json = json!({
            "server_id": record.server_id,
            "player_id": record.player_id,
            "ip_masked": masked_ip,
            "ip_sha256": sha256_hex(ip.as_bytes()),
            "actor_id": record.actor_id,
            "reason": record.reason,
            "unmasked_at_ms": record.unmasked_at_ms,
            "audit_event_id": record.audit_event_id,
        })
        .to_string();
        let result = json!({
            "server_id": server_id,
            "player_id": player_id,
            "ip_unmasked": ip,
            "revision": new_revision,
            "audited": true,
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
                StateMutation::PutUnmask {
                    key: format!("{server_id}:{player_id}"),
                    record,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_appeal_decide(
        &self,
        request: &ActionRequest,
        appeal_id: &str,
        decision: AppealDecision,
        reason: Option<&str>,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let Some(existing) = self.appeals.get(appeal_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "appeal not found",
            ));
        };
        let key = format!("appeal:{appeal_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        if existing.decision.is_some() {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "appeal already decided",
            ));
        }
        let decision_reason = reason.unwrap_or_default().trim().to_string();
        if decision_reason.is_empty() {
            return Err(MutationError::new(
                400,
                ErrorCode::ReasonRequired,
                "appeal decision requires a reason",
            ));
        }
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        updated.state = "decided".into();
        updated.decision = Some(decision);
        updated.decision_reason = Some(decision_reason);
        updated.decided_by = Some(principal.actor_id.clone());
        updated.decided_at_ms = Some(now);
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "appeal_id": appeal_id,
            "punishment_id": updated.punishment_id,
            "decision": decision.as_str(),
            "decided_by": principal.actor_id,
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
                StateMutation::PutAppeal { appeal: updated },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_liveops_schedule(
        &self,
        request: &ActionRequest,
        server_id: &str,
        at_ms: u64,
        action: LiveOpsAction,
        timezone: Option<&str>,
        message: Option<&str>,
        schedule_id: Option<&str>,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if server_id.is_empty() || server_id.len() > 64 || server_id.chars().any(|c| c.is_control())
        {
            return Err(MutationError::invalid("invalid server_id"));
        }
        if at_ms <= now {
            return Err(MutationError::invalid(
                "scheduled time must be in the future",
            ));
        }
        const MAX_AHEAD_MS: u64 = 366 * 24 * 3600 * 1000;
        if at_ms > now.saturating_add(MAX_AHEAD_MS) {
            return Err(MutationError::invalid(
                "scheduled time is too far in the future",
            ));
        }
        let timezone = timezone.unwrap_or("UTC").trim();
        if !validate_timezone(timezone) {
            return Err(MutationError::invalid("invalid timezone"));
        }
        let message = match message {
            Some(m) => Some(validate_note(m, 1024).map_err(MutationError::invalid)?),
            None => None,
        };
        let id = match schedule_id {
            Some(id) if !id.trim().is_empty() => {
                if id.len() > 64 || id.chars().any(|c| c.is_control()) {
                    return Err(MutationError::invalid("invalid schedule_id"));
                }
                id.to_string()
            }
            _ => format!("lo-{}", make_uuidv7(now)),
        };
        if self.liveops.contains_key(&id) {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "live-ops schedule already exists",
            ));
        }
        let key = format!("liveops:{id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let record = LiveOpsRecord {
            schedule_id: id.clone(),
            server_id: server_id.to_string(),
            at_ms,
            timezone: timezone.to_string(),
            action,
            message,
            status: "scheduled".into(),
            created_by: principal.actor_id.clone(),
            created_at_ms: now,
            cancelled_by: None,
            cancelled_at_ms: None,
            cancel_reason: None,
            revision: new_revision,
        };
        let after_json = serde_json::to_string(&record).unwrap_or_default();
        let result = json!({
            "schedule_id": id,
            "server_id": server_id,
            "at_ms": at_ms,
            "timezone": timezone,
            "action": action,
            "status": "scheduled",
            "revision": new_revision,
            "typed_action_only": true,
        });
        Ok(PreparedAction {
            before_sha: sha256_hex(b"{}"),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PutLiveOps { schedule: record },
            ],
            diff_before: "{}".into(),
            diff_after: after_json,
        })
    }

    fn prepare_liveops_cancel(
        &self,
        request: &ActionRequest,
        schedule_id: &str,
        reason: Option<&str>,
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let Some(existing) = self.liveops.get(schedule_id) else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "live-ops schedule not found",
            ));
        };
        let key = format!("liveops:{schedule_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        if existing.status == "cancelled" {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "schedule is already cancelled",
            ));
        }
        let before_json = serde_json::to_string(existing).unwrap_or_default();
        let mut updated = existing.clone();
        updated.status = "cancelled".into();
        updated.cancelled_by = Some(principal.actor_id.clone());
        updated.cancelled_at_ms = Some(now);
        updated.cancel_reason = reason.map(str::to_string);
        updated.revision = new_revision;
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        let result = json!({
            "schedule_id": schedule_id,
            "status": "cancelled",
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
                StateMutation::PutLiveOps { schedule: updated },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_staff_handover(
        &self,
        request: &ActionRequest,
        note: &str,
        unresolved_items: &[String],
        principal: &Principal,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let note = validate_note(note, crate::e1e::MAX_HANDOVER_NOTE_BYTES)
            .map_err(MutationError::invalid)?;
        if unresolved_items.len() > 32 {
            return Err(MutationError::invalid("too many unresolved items"));
        }
        let mut items = Vec::new();
        for item in unresolved_items {
            items.push(validate_note(item, 256).map_err(MutationError::invalid)?);
        }
        let key = "staff:handover".to_string();
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let before_json = serde_json::to_string(&self.staff_handover).unwrap_or_default();
        let handover = StaffHandover {
            revision: new_revision,
            note,
            unresolved_items: items,
            actor_id: principal.actor_id.clone(),
            written_at_ms: now,
        };
        let after_json = serde_json::to_string(&handover).unwrap_or_default();
        let result = json!({
            "revision": new_revision,
            "unresolved_count": handover.unresolved_items.len(),
            "written_at_ms": now,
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
                StateMutation::SetStaffHandover { handover },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    pub fn configure_supervisor(&mut self, supervisor: Arc<ProcessSupervisor>) {
        self.supervisor = Some(supervisor);
    }

    pub fn configure_server_dirs(&mut self, server_dirs: HashMap<String, PathBuf>) {
        self.server_dirs = server_dirs;
        self.mods.configure_server_dirs(self.server_dirs.clone());
        self.datapacks
            .configure_server_dirs(self.server_dirs.clone());
        self.resourcepacks
            .configure_server_dirs(self.server_dirs.clone());
    }

    pub fn server_root_for(&self, server_id: &str) -> PathBuf {
        self.server_dirs
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| self.files_root.join(server_id))
    }

    pub fn configure_panel_data_dir(&mut self, data_dir: PathBuf) {
        self.panel_data_dir = Some(data_dir);
    }

    pub fn configure_roots(&mut self, files_root: PathBuf, config_root: PathBuf) {
        self.files_root = files_root;
        self.config_root = config_root;
        self.mods.configure(&self.files_root);
        self.datapacks.configure(&self.files_root);
        self.mods.configure_server_dirs(self.server_dirs.clone());
        self.datapacks
            .configure_server_dirs(self.server_dirs.clone());
        for ((server_id, world_id), revision) in self.datapacks.manifest_revisions() {
            self.revisions
                .entry(format!("datapacks:{server_id}:{world_id}"))
                .or_insert(revision);
        }
        for (server_id, revision) in self.resourcepacks.manifest_revisions() {
            self.revisions
                .entry(format!("resourcepacks:{server_id}"))
                .or_insert(revision);
        }
    }

    pub fn configure_catalog(&mut self, catalog: CatalogClient) {
        self.catalog = catalog;
    }

    pub fn set_mod_catalog_path(&mut self, path: Option<PathBuf>) {
        self.mods.set_catalog_path(path);
    }

    pub fn mods_view(&self, server_id: &str) -> mods::ServerModsView {
        self.mods.server_view(server_id)
    }

    pub fn datapacks_view(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<WorldDatapacksView, DatapacksError> {
        self.datapacks.view(server_id, world_id)
    }

    pub fn datapack_worlds(&self, server_id: &str) -> Vec<String> {
        self.datapacks.worlds_for(server_id)
    }

    pub fn set_datapack_runtime(&mut self, server_id: &str, running: bool, hot_reload: bool) {
        self.datapacks.set_runtime(server_id, running, hot_reload);
    }
    pub fn configure_resourcepacks(
        &mut self,
        public_origin: &str,
        external_fetch_enabled: bool,
        external_hosts: &[String],
    ) {
        self.resourcepacks.configure(
            &self.files_root,
            public_origin,
            external_fetch_enabled,
            external_hosts,
        );
        self.resourcepacks
            .configure_server_dirs(self.server_dirs.clone());
        for (server_id, revision) in self.resourcepacks.manifest_revisions() {
            self.revisions
                .entry(format!("resourcepacks:{server_id}"))
                .or_insert(revision);
        }
    }

    pub fn resourcepacks_view(
        &self,
        server_id: &str,
    ) -> Result<ResourcepacksView, ResourcepacksError> {
        self.resourcepacks.view(server_id)
    }

    pub fn resourcepacks_download(
        &self,
        server_id: &str,
        version_id: &str,
    ) -> Result<(ResourcePackVersion, Vec<u8>), ResourcepacksError> {
        self.resourcepacks.download(server_id, version_id)
    }

    pub fn resourcepack_find_server(
        &self,
        version_id: &str,
    ) -> Result<Option<String>, ResourcepacksError> {
        self.resourcepacks.find_version_server(version_id)
    }

    pub fn preview_resourcepack_properties(
        &self,
        server_id: &str,
        patch: &resourcepacks::ServerPropertiesPatch,
        base_sha256: &str,
    ) -> Result<resourcepacks::PropertiesPreview, ResourcepacksError> {
        self.resourcepacks
            .preview_properties(server_id, patch, base_sha256)
    }

    pub fn server_properties_view(
        &self,
        server_id: &str,
    ) -> Result<serde_json::Value, ResourcepacksError> {
        let props = self.resourcepacks.read_properties(server_id)?;
        let revision = self
            .revisions
            .get(&format!("config:{server_id}:server.properties"))
            .copied()
            .unwrap_or(1);
        Ok(json!({
            "server_id": server_id,
            "file": "server.properties",
            "exists": props.exists,
            "path": props.path.display().to_string(),
            "base_sha256": props.sha256,
            "revision": revision,
            "content_redacted": props.doc.redacted_text(),
        }))
    }

    pub fn preview_server_properties(
        &self,
        server_id: &str,
        content: Option<&str>,
        updates: &BTreeMap<String, Option<String>>,
        base_sha256: &str,
    ) -> Result<serde_json::Value, MutationError> {
        let base = self
            .resourcepacks
            .read_properties(server_id)
            .map_err(resourcepacks_error)?;
        if base.sha256 != base_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "base_sha256 does not match the current server.properties",
            ));
        }
        let after_doc = if let Some(raw) = content {
            if raw.len() > 4 * 1024 * 1024 || raw.contains('\0') {
                return Err(MutationError::invalid("invalid server.properties content"));
            }
            resourcepacks::PropertiesDoc::parse(raw)
        } else {
            let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
            for (key, value) in updates {
                let key = resourcepacks::validate_property_key(key).map_err(resourcepacks_error)?;
                let normalized = match value {
                    Some(v) => Some(
                        resourcepacks::validate_property_value(&key, v)
                            .map_err(resourcepacks_error)?,
                    ),
                    None => None,
                };
                changes.insert(key, normalized);
            }
            base.doc.apply_changes(&changes)
        };
        let new_content = after_doc.render();
        let state = self
            .resourcepacks
            .state(server_id)
            .map_err(resourcepacks_error)?;
        self.resourcepacks
            .validate_lockout_properties(server_id, &after_doc, &state)
            .map_err(resourcepacks_error)?;
        Ok(json!({
            "server_id": server_id,
            "file": "server.properties",
            "base_sha256": base.sha256,
            "new_sha256": sha256_hex(new_content.as_bytes()),
            "diff_before": base.doc.redacted_text(),
            "diff_after": after_doc.redacted_text(),
            "valid": true,
        }))
    }

    pub fn catalog_entries(&self) -> Vec<mods::CatalogEntryView> {
        self.mods.catalog_entries()
    }

    pub fn global_installed_mods(&self) -> Vec<(String, ModRecord)> {
        self.mods.global_installed()
    }

    pub fn mods_pending_restart(&self, server_id: &str) -> bool {
        self.mods.pending_restart(server_id)
    }

    pub fn set_mod_probe_failure(&mut self, server_id: &str, fail: bool) {
        self.mods.set_probe_failure(server_id, fail);
    }

    pub fn report_mods_applied(&mut self, server_id: &str, reported: &[String]) -> bool {
        self.mods.report_applied_mods(server_id, reported)
    }

    pub fn latest_mod_rollout(&self) -> Option<mods::RolloutRecord> {
        self.mods.latest_rollout()
    }

    pub fn seed_e1e_fixtures(&mut self, store: &Store, now: u64) {
        if !self.reports.is_empty() || !self.economy.accounts.is_empty() {
            return;
        }
        let seed = crate::e1e::seed_fixtures(store, now);
        self.reports = seed.reports;
        self.anticheat_violations = seed.anticheat_violations;
        self.economy = seed.economy;
        self.coreprotect = seed.coreprotect;
        self.appeals = seed.appeals;
        self.staff_handover = seed.staff_handover;
        self.revisions.extend(seed.revisions);
    }

    pub fn report_records(&self) -> Vec<ReportRecord> {
        self.reports.values().cloned().collect()
    }

    pub fn report_record(&self, report_id: &str) -> Option<ReportRecord> {
        self.reports.get(report_id).cloned()
    }

    pub fn anticheat_groups(&self) -> Vec<AnticheatGroup> {
        build_anticheat_groups(
            &self.anticheat_violations,
            &self.anticheat_decisions,
            &self.revisions,
        )
    }

    pub fn anticheat_groups_for_server(&self, server_id: Option<&str>) -> Vec<AnticheatGroup> {
        crate::e1e::build_anticheat_groups_for_scope(
            &self.anticheat_violations,
            &self.anticheat_decisions,
            &self.revisions,
            server_id,
        )
    }

    pub fn anticheat_groups_for_servers(&self, allowed: &[String]) -> Vec<AnticheatGroup> {
        crate::e1e::build_anticheat_groups_for_servers(
            &self.anticheat_violations,
            &self.anticheat_decisions,
            &self.revisions,
            allowed,
        )
    }

    pub fn record_anticheat_violation(&mut self, violation: AnticheatViolation) {
        self.anticheat_violations.push(violation);
    }

    pub fn economy_health_view(&self, now: u64) -> EconomyHealthView {
        economy_health(&self.economy, now)
    }

    pub fn economy_cases(&self) -> Vec<EconomyCase> {
        self.economy.cases.values().cloned().collect()
    }

    pub fn economy_case(&self, case_id: &str) -> Option<EconomyCase> {
        self.economy.cases.get(case_id).cloned()
    }

    pub fn staff_ops(&self, now: u64) -> crate::e1e::StaffOpsView {
        staff_ops_view(&self.reports, self.staff_handover.as_ref(), now)
    }

    pub fn appeals(&self) -> Vec<AppealRecord> {
        self.appeals.values().cloned().collect()
    }

    pub fn liveops_schedules(&self) -> Vec<LiveOpsRecord> {
        self.liveops.values().cloned().collect()
    }

    pub fn unmask_record(&self, server_id: &str, player_id: &str) -> Option<UnmaskRecord> {
        self.unmask_records
            .get(&format!("{server_id}:{player_id}"))
            .cloned()
    }

    pub fn player360(
        &self,
        store: &Store,
        server_id: &str,
        player: &crate::world::PlayerInfo,
        allow_unmasked_ip: bool,
    ) -> Player360View {
        let player_id = &player.player_id;
        let punishments: Vec<Punishment> = self
            .punishments
            .iter()
            .filter(|p| p.player_id == *player_id && p.server_id == server_id)
            .cloned()
            .collect();
        let reports: Vec<ReportRecord> = self
            .reports
            .values()
            .filter(|r| {
                r.server_id == server_id
                    && (r.subject_player_id == *player_id || r.reporter_id == *player_id)
            })
            .cloned()
            .collect();
        let anticheat_groups: Vec<AnticheatGroup> = self
            .anticheat_groups()
            .into_iter()
            .filter(|g| g.suspect_id == *player_id && g.server_id == server_id)
            .collect();
        let coreprotect: Vec<crate::e1e::CoreProtectSummary> = self
            .coreprotect
            .iter()
            .filter(|c| c.player_id == *player_id && c.server_id == server_id)
            .cloned()
            .collect();
        let economy_accounts: Vec<crate::e1e::EconomyAccount> = self
            .economy
            .accounts
            .iter()
            .filter(|a| a.player_id == *player_id)
            .cloned()
            .collect();
        let economy_transfers: Vec<crate::e1e::EconomyTransfer> = self
            .economy
            .transfers
            .iter()
            .filter(|t| t.from_player_id == *player_id || t.to_player_id == *player_id)
            .cloned()
            .collect();
        let unmask = if allow_unmasked_ip {
            self.unmask_record(server_id, player_id)
        } else {
            None
        };
        let mut evidence = Vec::new();
        for report in &reports {
            if !evidence
                .iter()
                .any(|e: &EvidenceRef| e.id == report.snapshot_evidence.id)
            {
                evidence.push(report.snapshot_evidence.clone());
            }
        }
        for group in &anticheat_groups {
            for ev in &group.evidence {
                if !evidence.iter().any(|e: &EvidenceRef| e.id == ev.id) {
                    evidence.push(ev.clone());
                }
            }
        }
        let mut timeline = Vec::new();
        for p in &punishments {
            timeline.push(PlayerTimelineItem {
                ts_ms: p.created_at_ms,
                kind: "punishment".into(),
                summary: format!("{} by {}: {}", p.op, p.actor_id, clean_text(&p.reason, 120)),
                actor_id: Some(p.actor_id.clone()),
                evidence: Vec::new(),
            });
        }
        for r in &reports {
            timeline.push(PlayerTimelineItem {
                ts_ms: r.created_at_ms,
                kind: "report".into(),
                summary: format!(
                    "report {} ({}) {}",
                    r.report_id,
                    r.category,
                    r.state.as_str()
                ),
                actor_id: Some(r.reporter_id.clone()),
                evidence: vec![r.snapshot_evidence.clone()],
            });
        }
        for t in &economy_transfers {
            timeline.push(PlayerTimelineItem {
                ts_ms: t.ts_ms,
                kind: "economy_transfer".into(),
                summary: format!(
                    "{} {} -> {} ({})",
                    t.amount, t.from_player_id, t.to_player_id, t.kind
                ),
                actor_id: None,
                evidence: Vec::new(),
            });
        }
        let audit_events = store.list_audit(500, None);
        for ev in audit_events.into_iter().filter(|a| {
            a.target.as_deref().is_some_and(|t| t.contains(player_id))
                || a.payload.contains(player_id)
        }) {
            timeline.push(PlayerTimelineItem {
                ts_ms: ev.ts_ms,
                kind: "audit".into(),
                summary: ev.summary,
                actor_id: Some(ev.actor),
                evidence: Vec::new(),
            });
        }
        timeline.sort_by_key(|a| std::cmp::Reverse(a.ts_ms));
        timeline.truncate(100);
        Player360View {
            server_id: server_id.to_string(),
            player_id: player_id.clone(),
            name: player.name.clone(),
            online: player.online,
            last_seen_ms: player.last_seen_ms,
            playtime_secs: player.playtime_secs,
            ping_ms: player.ping_ms,
            operator: player.operator,
            ip_masked: player.ip_masked.clone(),
            ip_unmasked: unmask.as_ref().map(|u| u.ip.clone()),
            unmasked_at_ms: unmask.as_ref().map(|u| u.unmasked_at_ms),
            unmasked_by: unmask.as_ref().map(|u| u.actor_id.clone()),
            punishments,
            reports,
            anticheat_groups,
            coreprotect,
            economy_accounts,
            economy_transfers,
            evidence,
            timeline,
        }
    }

    pub fn load_persisted_e1d(&mut self, store: &Store) {
        for (payload, revision) in store.list_proxies() {
            if let Ok(mut proxy) = serde_json::from_str::<ProxyState>(&payload) {
                proxy.revision = revision;
                self.revisions
                    .insert(format!("proxy:{}", proxy.proxy_id), revision);
                self.proxies.insert(proxy.proxy_id.clone(), proxy);
            }
        }
        for (payload, revision) in store.list_rolling_restarts() {
            if let Ok(mut run) = serde_json::from_str::<RollingRestartRun>(&payload) {
                run.revision = revision;
                self.revisions
                    .insert(format!("rolling-group:{}", run.group_id), revision);
                self.rolling_runs.insert(run.run_id.clone(), run);
            }
        }
    }

    pub fn seed_e1d_fixtures(&mut self, store: &Store, now: u64) {
        if !self.proxies.is_empty() || !store.list_proxies().is_empty() {
            return;
        }
        let proxy = crate::proxy::fixture_proxy(now);
        let json_state = serde_json::to_string(&proxy).unwrap_or_default();
        let _ = store.put_proxy(&proxy.proxy_id, &json_state, proxy.revision);
        self.revisions
            .insert(format!("proxy:{}", proxy.proxy_id), proxy.revision);
        self.proxies.insert(proxy.proxy_id.clone(), proxy);
    }

    pub fn proxy_views(&self, now: u64) -> Vec<ProxyView> {
        let mut out: Vec<ProxyView> = self
            .proxies
            .values()
            .map(|state| {
                let mut normalized = state.clone();
                for backend in &mut normalized.backends {
                    backend.refresh_status(now);
                }
                ProxyView {
                    state: normalized,
                    stale: false,
                    actions_disabled: false,
                    stale_reason: None,
                }
            })
            .collect();
        out.sort_by(|a, b| a.state.proxy_id.cmp(&b.state.proxy_id));
        out
    }

    pub fn rolling_runs(&self) -> Vec<RollingRestartRun> {
        let mut out: Vec<RollingRestartRun> = self.rolling_runs.values().cloned().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        out
    }

    pub fn rolling_run(&self, run_id: &str) -> Option<RollingRestartRun> {
        self.rolling_runs.get(run_id).cloned()
    }

    pub fn set_rolling_probe(&mut self, server_id: &str, reason: Option<&str>) {
        match reason {
            Some(r) => {
                self.rolling_probe_reasons
                    .insert(server_id.to_string(), r.to_string());
            }
            None => {
                self.rolling_probe_reasons.remove(server_id);
            }
        }
    }

    fn proxy_not_found(proxy_id: &str) -> MutationError {
        MutationError::new(
            404,
            ErrorCode::NotFound,
            format!("unknown proxy {proxy_id}"),
        )
    }

    fn prepare_proxy_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let proxy_id = match &request.input {
            ActionInput::ProxyBackendAdd { proxy_id, .. }
            | ActionInput::ProxyBackendDrain { proxy_id, .. }
            | ActionInput::ProxyBackendUndrain { proxy_id, .. }
            | ActionInput::ProxyBackendRemove { proxy_id, .. }
            | ActionInput::ProxyTransferPlayer { proxy_id, .. }
            | ActionInput::ProxyMaintenanceSet { proxy_id, .. }
            | ActionInput::ProxyMotdSet { proxy_id, .. }
            | ActionInput::ProxyForcedHostsSet { proxy_id, .. }
            | ActionInput::ProxyCapSet { proxy_id, .. } => proxy_id.as_str(),
            _ => return Err(MutationError::invalid("not a proxy action")),
        };
        if let TargetScope::Proxy { proxy_id: scoped } = target_scope
            && scoped != proxy_id
        {
            return Err(MutationError::invalid("proxy target scope mismatch"));
        }
        let original = self
            .proxies
            .get(proxy_id)
            .cloned()
            .ok_or_else(|| Self::proxy_not_found(proxy_id))?;
        let key = format!("proxy:{proxy_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let mut updated = original.clone();
        updated.revision = new_revision;
        updated.updated_at_ms = now;
        let mut action_result = json!({});

        match &request.input {
            ActionInput::ProxyBackendAdd {
                backend_id,
                address,
                server_id,
                weight,
                ..
            } => {
                if !proxy::valid_backend_id(backend_id) {
                    return Err(MutationError::invalid("invalid backend_id"));
                }
                if !proxy::valid_address(address) {
                    return Err(MutationError::invalid(
                        "backend address must be host:port without spaces",
                    ));
                }
                if updated.backends.iter().any(|b| b.backend_id == *backend_id) {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "backend already exists",
                    ));
                }
                if updated.backends.len() >= proxy::MAX_PROXY_BACKENDS {
                    return Err(MutationError::new(
                        400,
                        ErrorCode::CapExceeded,
                        "proxy backend cap exceeded",
                    ));
                }
                if let Some(sid) = server_id
                    && (sid.is_empty() || sid.len() > 64 || sid.chars().any(|c| c.is_control()))
                {
                    return Err(MutationError::invalid("invalid server_id"));
                }
                let node_id = match server_id.as_deref() {
                    Some("smp-main") => Some("pc-fixe".to_string()),
                    Some("events") => Some("node-eu-1".to_string()),
                    Some("creative") => Some("node-awaiting".to_string()),
                    Some(_) => updated.node_id.clone(),
                    None => updated.node_id.clone(),
                };
                let mut backend = ProxyBackend {
                    backend_id: backend_id.clone(),
                    server_id: server_id.clone(),
                    address: address.trim().to_string(),
                    node_id,
                    weight: weight.unwrap_or(1),
                    draining: false,
                    drain_countdown_secs: 0,
                    drain_started_ms: None,
                    online_players: 0,
                    healthy: true,
                    status: "online".into(),
                };
                if backend.weight > 1000 {
                    return Err(MutationError::invalid("backend weight must be <= 1000"));
                }
                backend.refresh_status(now);
                updated.backends.push(backend.clone());
                action_result = json!({
                    "backend": backend,
                    "backend_id": backend_id,
                });
            }
            ActionInput::ProxyBackendDrain {
                backend_id,
                countdown_secs,
                ..
            } => {
                if *countdown_secs > proxy::MAX_DRAIN_COUNTDOWN_SECS {
                    return Err(MutationError::invalid("drain countdown exceeds maximum"));
                }
                let backend = updated
                    .backends
                    .iter_mut()
                    .find(|b| b.backend_id == *backend_id)
                    .ok_or_else(|| {
                        MutationError::new(404, ErrorCode::NotFound, "unknown backend")
                    })?;
                if backend.draining {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "backend is already draining",
                    ));
                }
                backend.draining = true;
                backend.drain_countdown_secs = *countdown_secs;
                backend.drain_started_ms = Some(now);
                backend.refresh_status(now);
                action_result = json!({
                    "backend": backend.clone(),
                    "backend_id": backend_id,
                    "draining": true,
                    "countdown_secs": countdown_secs,
                    "transfer_countdown_secs": countdown_secs,
                    "players_to_transfer": backend.online_players,
                    "remaining_secs": backend.drain_remaining_secs(now).unwrap_or(0),
                });
            }
            ActionInput::ProxyBackendUndrain { backend_id, .. } => {
                let backend = updated
                    .backends
                    .iter_mut()
                    .find(|b| b.backend_id == *backend_id)
                    .ok_or_else(|| {
                        MutationError::new(404, ErrorCode::NotFound, "unknown backend")
                    })?;
                if !backend.draining {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "backend is not draining",
                    ));
                }
                backend.draining = false;
                backend.drain_countdown_secs = 0;
                backend.drain_started_ms = None;
                backend.refresh_status(now);
                action_result = json!({
                    "backend": backend.clone(),
                    "backend_id": backend_id,
                    "draining": false,
                });
            }
            ActionInput::ProxyBackendRemove { backend_id, .. } => {
                let pos = updated
                    .backends
                    .iter()
                    .position(|b| b.backend_id == *backend_id)
                    .ok_or_else(|| {
                        MutationError::new(404, ErrorCode::NotFound, "unknown backend")
                    })?;
                let removed = updated.backends.remove(pos);
                updated.forced_hosts.retain(|f| f.backend_id != *backend_id);
                action_result = json!({
                    "removed_backend": removed,
                    "backend_id": backend_id,
                });
            }
            ActionInput::ProxyTransferPlayer {
                player_id,
                to_backend,
                from_backend,
                ..
            } => {
                if player_id.trim().is_empty()
                    || player_id.len() > 64
                    || player_id
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(MutationError::invalid("invalid player_id"));
                }
                let target_index = updated
                    .backends
                    .iter()
                    .position(|b| b.backend_id == *to_backend)
                    .ok_or_else(|| {
                        MutationError::new(404, ErrorCode::NotFound, "unknown target backend")
                    })?;
                if updated.backends[target_index].draining
                    || !updated.backends[target_index].healthy
                {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "target backend is draining or unhealthy",
                    ));
                }
                if updated.player_cap > 0
                    && updated.backends[target_index].online_players >= updated.player_cap
                {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "target backend is at player cap",
                    ));
                }
                let from = if let Some(from) = from_backend {
                    if from == to_backend {
                        return Err(MutationError::invalid(
                            "transfer target must differ from source backend",
                        ));
                    }
                    let source = updated
                        .backends
                        .iter_mut()
                        .find(|b| b.backend_id == *from)
                        .ok_or_else(|| {
                            MutationError::new(404, ErrorCode::NotFound, "unknown source backend")
                        })?;
                    source.online_players = source.online_players.saturating_sub(1);
                    Some(from.clone())
                } else {
                    None
                };
                updated.backends[target_index].online_players += 1;
                action_result = json!({
                    "transfer": {
                        "player_id": player_id,
                        "from_backend": from,
                        "to_backend": to_backend,
                        "status": "transferred",
                    },
                    "player_id": player_id,
                    "to_backend": to_backend,
                });
            }
            ActionInput::ProxyForcedHostsSet { forced_hosts, .. } => {
                if forced_hosts.len() > proxy::MAX_FORCED_HOSTS {
                    return Err(MutationError::new(
                        400,
                        ErrorCode::CapExceeded,
                        "forced hosts cap exceeded",
                    ));
                }
                let mut seen = std::collections::HashSet::new();
                let mut normalized = Vec::with_capacity(forced_hosts.len());
                for fh in forced_hosts {
                    if !proxy::valid_forced_host(&fh.host) {
                        return Err(MutationError::invalid("invalid forced host"));
                    }
                    let host = fh.host.trim().to_ascii_lowercase();
                    if !seen.insert(host.clone()) {
                        return Err(MutationError::invalid("duplicate forced host"));
                    }
                    if !updated
                        .backends
                        .iter()
                        .any(|b| b.backend_id == fh.backend_id)
                    {
                        return Err(MutationError::new(
                            404,
                            ErrorCode::NotFound,
                            "forced host references unknown backend",
                        ));
                    }
                    normalized.push(ForcedHost {
                        host,
                        backend_id: fh.backend_id.clone(),
                    });
                }
                updated.forced_hosts = normalized.clone();
                action_result = json!({ "forced_hosts": normalized });
            }
            ActionInput::ProxyMotdSet { motd, .. } => {
                let cleaned = proxy::validate_text(motd, proxy::MAX_MOTD_BYTES)
                    .map_err(MutationError::invalid)?;
                updated.motd = cleaned.clone();
                action_result = json!({ "motd": cleaned });
            }
            ActionInput::ProxyMaintenanceSet {
                enabled, message, ..
            } => {
                let default_message = "Server is under maintenance";
                let raw = if message.trim().is_empty() && *enabled {
                    default_message
                } else {
                    message.as_str()
                };
                let cleaned = proxy::validate_text(raw, proxy::MAX_MAINTENANCE_BYTES)
                    .map_err(MutationError::invalid)?;
                updated.maintenance = *enabled;
                if !cleaned.is_empty() {
                    updated.maintenance_message = cleaned.clone();
                }
                action_result = json!({
                    "maintenance": enabled,
                    "maintenance_message": updated.maintenance_message,
                });
            }
            ActionInput::ProxyCapSet { max_players, .. } => {
                if *max_players == 0 {
                    return Err(MutationError::invalid("player cap must be >= 1"));
                }
                updated.player_cap = *max_players as u32;
                action_result = json!({ "player_cap": updated.player_cap });
            }
            _ => unreachable!(),
        }
        updated.revision = new_revision;
        let before_json = serde_json::to_string(&original).unwrap_or_default();
        let after_json = serde_json::to_string(&updated).unwrap_or_default();
        action_result["revision"] = json!(new_revision);
        action_result["proxy"] = serde_json::to_value(&updated).unwrap_or(Value::Null);
        Ok(PreparedAction {
            before_sha: sha256_hex(before_json.as_bytes()),
            after_sha: sha256_hex(after_json.as_bytes()),
            new_revision,
            result: action_result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::PersistProxy { proxy: updated },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    fn prepare_rolling_action(
        &self,
        request: &ActionRequest,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id, .. } = target_scope
            && matches!(
                &request.input,
                ActionInput::RollingRestartStart { server_ids, .. }
                    if server_ids.first().is_some_and(|s| s != server_id)
            )
        {
            return Err(MutationError::invalid("rolling target scope mismatch"));
        }
        match &request.input {
            ActionInput::RollingRestartStart {
                group_id,
                server_ids,
                drain_countdown_secs,
                health_timeout_secs,
            } => {
                if !proxy::valid_backend_id(group_id) {
                    return Err(MutationError::invalid("invalid group_id"));
                }
                if server_ids.is_empty() {
                    return Err(MutationError::invalid(
                        "rolling restart requires server_ids",
                    ));
                }
                if server_ids.len() > crate::rolling::MAX_ROLLING_SERVERS {
                    return Err(MutationError::new(
                        400,
                        ErrorCode::CapExceeded,
                        "rolling restart server cap exceeded",
                    ));
                }
                let mut seen = std::collections::HashSet::new();
                for sid in server_ids {
                    if sid.is_empty()
                        || sid.len() > 64
                        || sid.chars().any(|c| c.is_control())
                        || !seen.insert(sid.clone())
                    {
                        return Err(MutationError::invalid(
                            "invalid or duplicate server_id in rolling restart",
                        ));
                    }
                }
                if *drain_countdown_secs > proxy::MAX_DRAIN_COUNTDOWN_SECS {
                    return Err(MutationError::invalid("drain countdown exceeds maximum"));
                }
                let timeout =
                    health_timeout_secs.unwrap_or(crate::rolling::DEFAULT_HEALTH_TIMEOUT_SECS);
                if !(1..=600).contains(&timeout) {
                    return Err(MutationError::invalid(
                        "health_timeout_secs must be 1..=600",
                    ));
                }
                if self
                    .rolling_runs
                    .values()
                    .any(|r| r.group_id == *group_id && r.active())
                {
                    return Err(MutationError::new(
                        409,
                        ErrorCode::Conflict,
                        "an active rolling restart already exists for this group",
                    ));
                }
                let key = format!("rolling-group:{group_id}");
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let run = RollingRestartRun {
                    run_id: format!("rr-{}", make_uuidv7(now)),
                    group_id: group_id.clone(),
                    server_ids: server_ids.clone(),
                    current_index: 0,
                    current_step: ROLLING_STEPS[0].to_string(),
                    status: "running".into(),
                    revision: new_revision,
                    created_at_ms: now,
                    updated_at_ms: now,
                    step_started_ms: now,
                    drain_countdown_secs: *drain_countdown_secs,
                    health_timeout_secs: timeout,
                    down_server: None,
                    failed_server: None,
                    last_error: None,
                    transitions: Vec::new(),
                };
                let before_json =
                    serde_json::json!({ "group_id": group_id, "active": false }).to_string();
                let after_json = serde_json::to_string(&run).unwrap_or_default();
                Ok(PreparedAction {
                    before_sha: sha256_hex(before_json.as_bytes()),
                    after_sha: sha256_hex(after_json.as_bytes()),
                    new_revision,
                    result: json!({ "run": run, "run_id": run.run_id, "revision": new_revision }),
                    mutations: vec![
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                        StateMutation::PersistRolling { run },
                    ],
                    diff_before: before_json,
                    diff_after: after_json,
                })
            }
            ActionInput::RollingRestartPause { run_id }
            | ActionInput::RollingRestartResume { run_id }
            | ActionInput::RollingRestartAbort { run_id } => {
                let original = self.rolling_runs.get(run_id).cloned().ok_or_else(|| {
                    MutationError::new(404, ErrorCode::NotFound, format!("unknown run {run_id}"))
                })?;
                let key = format!("rolling-group:{}", original.group_id);
                let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
                let mut updated = original.clone();
                match &request.input {
                    ActionInput::RollingRestartPause { .. } => {
                        if original.status != "running" {
                            return Err(MutationError::new(
                                409,
                                ErrorCode::Conflict,
                                "only a running rolling restart can be paused",
                            ));
                        }
                        updated.status = "paused".into();
                    }
                    ActionInput::RollingRestartResume { .. } => {
                        if original.status != "paused" {
                            return Err(MutationError::new(
                                409,
                                ErrorCode::Conflict,
                                "only a paused rolling restart can be resumed",
                            ));
                        }
                        updated.status = "running".into();
                    }
                    ActionInput::RollingRestartAbort { .. } => {
                        if !original.active() {
                            return Err(MutationError::new(
                                409,
                                ErrorCode::Conflict,
                                "only an active rolling restart can be aborted",
                            ));
                        }
                        updated.status = "aborted".into();
                        updated.down_server = None;
                        updated.last_error = Some("aborted by operator".into());
                    }
                    _ => unreachable!(),
                }
                updated.revision = new_revision;
                updated.updated_at_ms = now;
                let before_json = serde_json::to_string(&original).unwrap_or_default();
                let after_json = serde_json::to_string(&updated).unwrap_or_default();
                Ok(PreparedAction {
                    before_sha: sha256_hex(before_json.as_bytes()),
                    after_sha: sha256_hex(after_json.as_bytes()),
                    new_revision,
                    result: json!({
                        "run": updated,
                        "run_id": updated.run_id,
                        "status": updated.status,
                        "revision": new_revision,
                    }),
                    mutations: vec![
                        StateMutation::SetRevision {
                            key,
                            revision: new_revision,
                        },
                        StateMutation::PersistRolling { run: updated },
                    ],
                    diff_before: before_json,
                    diff_after: after_json,
                })
            }
            _ => Err(MutationError::invalid("not a rolling restart action")),
        }
    }

    pub fn advance_rolling_run(
        &mut self,
        store: &Store,
        run_id: &str,
        now: u64,
    ) -> Result<RollingRestartRun, MutationError> {
        let original = self.rolling_runs.get(run_id).cloned().ok_or_else(|| {
            MutationError::new(404, ErrorCode::NotFound, format!("unknown run {run_id}"))
        })?;
        if original.status != "running" {
            return Ok(original);
        }
        let Some(server) = original.current_server().map(str::to_string) else {
            return Ok(original);
        };
        let step = original.current_step.clone();
        let mut updated = original.clone();
        let mut transition_status = "completed";
        let mut detail: Option<String> = None;
        match step.as_str() {
            "drain" => {
                updated.current_step = "save".into();
            }
            "save" => {
                updated.current_step = "stop".into();
            }
            "stop" => {
                updated.down_server = Some(server.clone());
                updated.current_step = "start".into();
            }
            "start" => {
                updated.down_server = None;
                updated.current_step = "health_probe".into();
            }
            "health_probe" => {
                let elapsed = now.saturating_sub(original.step_started_ms);
                let timeout_ms = (original.health_timeout_secs as u64) * 1000;
                let failure = self
                    .rolling_probe_reasons
                    .get(&server)
                    .cloned()
                    .or_else(|| (elapsed > timeout_ms).then(|| "timeout".to_string()));
                if let Some(reason) = failure {
                    transition_status = "failed";
                    detail = Some(format!("health probe failed: {reason}"));
                    updated.status = "aborted".into();
                    updated.failed_server = Some(server.clone());
                    updated.last_error = Some(format!("health probe failed: {reason}"));
                } else if original.current_index + 1 < original.server_ids.len() {
                    updated.current_index += 1;
                    updated.current_step = ROLLING_STEPS[0].into();
                } else {
                    updated.status = "completed".into();
                    updated.current_step = "done".into();
                }
            }
            _ => return Ok(original),
        }
        let new_revision = original.revision + 1;
        updated.revision = new_revision;
        updated.updated_at_ms = now;
        updated.step_started_ms = now;
        updated.transitions.push(RollingTransition {
            server_id: server.clone(),
            step: step.clone(),
            status: transition_status.into(),
            ts_ms: now,
            detail: detail.clone().or_else(|| {
                (step == "drain" && original.drain_countdown_secs > 0)
                    .then(|| format!("countdown {}s", original.drain_countdown_secs))
            }),
        });
        let key = format!("rolling-group:{}", updated.group_id);
        self.revisions.insert(key, new_revision);
        let payload = serde_json::to_string(&updated).unwrap_or_default();
        store
            .put_rolling_restart(&updated.run_id, &payload, new_revision)
            .map_err(|e| MutationError::new(500, ErrorCode::Internal, e))?;
        let _ = store.append_audit(
            "system:rolling-restart",
            "rolling_restart_transition",
            &format!(
                "rolling restart {} server {} step {} {}",
                updated.run_id, server, step, transition_status
            ),
            Some(&format!("rolling:{}", updated.group_id)),
            None,
            None,
            &json!({
                "run_id": updated.run_id,
                "group_id": updated.group_id,
                "server_id": server,
                "step": step,
                "status": transition_status,
                "detail": detail,
                "revision": new_revision,
                "down_server": updated.down_server,
                "max_unavailable": 1,
            })
            .to_string(),
        );
        self.rolling_runs
            .insert(updated.run_id.clone(), updated.clone());
        Ok(updated)
    }

    pub fn expire_preview(&mut self, preview_id: &str) -> bool {
        if let Some(token) = self.previews.get_mut(preview_id) {
            token.expires_at_ms = 0;
            true
        } else {
            false
        }
    }

    pub fn create_preview(
        &mut self,
        store: &Store,
        principal: &Principal,
        req: &PreviewRequest,
        node_id: Option<String>,
        now: u64,
    ) -> Result<PreviewResponse, MutationHttpOutcome> {
        let server_id = req.server_id();
        if server_id.is_empty() || server_id.len() > 64 || server_id.chars().any(|c| c.is_control())
        {
            return Err(mutation_failure(
                400,
                ErrorCode::InvalidInput,
                "invalid server_id",
                None,
            ));
        }
        let permission = match req.kind() {
            PreviewKind::Rollback => Permission::PanelRollbackPreview,
            PreviewKind::BackupRestore => Permission::PanelBackupExecute,
        };
        let target = TargetScope::Server {
            server_id: server_id.to_string(),
            node_id,
        };
        if let Err(reason) = rbac::authorize(&principal.grants, permission, &target) {
            return Err(mutation_failure(
                403,
                ErrorCode::Forbidden,
                &format!("forbidden: {}", reason.as_str()),
                None,
            ));
        }
        let preview_id = format!("pv-{}", make_uuidv7(now));
        let (affected_count, expected_revision, state_fingerprint, plan, diff, target_id) =
            match req {
                PreviewRequest::Rollback {
                    server_id,
                    target_event_id,
                } => {
                    let events = store.list_audit(2000, None);
                    let (entries, plan_json) =
                        rollback::build_rollback_plan(&events, server_id, target_event_id)
                            .map_err(|e| mutation_failure(404, ErrorCode::NotFound, &e, None))?;
                    let key = format!("rollback:{server_id}");
                    let revision = self.revisions.get(&key).copied().unwrap_or(1);
                    let state = self
                        .rollback_states
                        .get(server_id)
                        .cloned()
                        .unwrap_or_else(|| RollbackState::initial(server_id));
                    let fingerprint = sha256_hex(
                        format!("{}|{}|{}", state.content_sha256, revision, plan_json).as_bytes(),
                    );
                    let diff = rollback::rollback_diff(&entries, server_id);
                    let plan = json!({ "entries": entries, "plan_json": plan_json });
                    (
                        entries_len(&plan),
                        revision,
                        fingerprint,
                        plan,
                        diff,
                        target_event_id.clone(),
                    )
                }
                PreviewRequest::BackupRestore {
                    server_id,
                    backup_id,
                } => {
                    let Some(backup) = self.backups.get(backup_id).cloned() else {
                        return Err(mutation_failure(
                            404,
                            ErrorCode::NotFound,
                            "backup not found",
                            None,
                        ));
                    };
                    if backup.server_id != *server_id {
                        return Err(mutation_failure(
                            404,
                            ErrorCode::NotFound,
                            "backup not found",
                            None,
                        ));
                    }
                    verify_backup_archive(&self.files_root, server_id, &backup)
                        .map_err(|e| mutation_failure(e.status, e.code, &e.message, None))?;
                    let key = format!("backups:{server_id}");
                    let revision = self.revisions.get(&key).copied().unwrap_or(1);
                    let before_json = serde_json::to_string(&backup).unwrap_or_default();
                    let fingerprint = sha256_hex(format!("{before_json}|{revision}").as_bytes());
                    let diff =
                        rollback::backup_diff(backup_id, &backup.manifest_sha256, &backup.status);
                    let plan = serde_json::to_value(&backup).unwrap_or(json!({}));
                    (1u64, revision, fingerprint, plan, diff, backup_id.clone())
                }
            };
        let preview_sha256 = rollback::compute_preview_hash(
            req.kind(),
            server_id,
            &target_id,
            affected_count,
            expected_revision,
            &state_fingerprint,
            &plan,
        );
        let expires_at_ms = now.saturating_add(rollback::PREVIEW_TTL_MS);
        let token = PreviewToken {
            preview_id: preview_id.clone(),
            kind: req.kind(),
            server_id: server_id.to_string(),
            target_id: target_id.clone(),
            affected_count,
            expected_revision,
            preview_sha256: preview_sha256.clone(),
            state_fingerprint,
            issued_at_ms: now,
            expires_at_ms,
            plan,
        };
        self.previews.insert(preview_id.clone(), token);
        Ok(PreviewResponse {
            preview_id,
            kind: req.kind(),
            server_id: server_id.to_string(),
            target_id,
            affected_count,
            expected_revision,
            preview_sha256,
            issued_at_ms: now,
            expires_at_ms,
            diff,
        })
    }

    fn validate_preview_token(
        &self,
        kind: PreviewKind,
        preview_id: Option<&str>,
        preview_sha256: Option<&str>,
        server_id: &str,
        target_id: Option<&str>,
        now: u64,
    ) -> Result<PreviewToken, MutationError> {
        let Some(preview_id) = preview_id.filter(|p| !p.trim().is_empty()) else {
            return Err(MutationError::invalid(
                "preview token is required; create a preview before applying",
            ));
        };
        let Some(preview_sha256) = preview_sha256.filter(|s| !s.trim().is_empty()) else {
            return Err(MutationError::invalid(
                "preview_sha256 is required; create a preview before applying",
            ));
        };
        let Some(token) = self.previews.get(preview_id).cloned() else {
            return Err(MutationError::invalid("unknown or forged preview token"));
        };
        if token.kind != kind || token.server_id != server_id {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview token is bound to a different action or server",
            ));
        }
        if let Some(target) = target_id
            && token.target_id != target
        {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview token is bound to a different target",
            ));
        }
        if token.expires_at_ms <= now {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview token has expired; create a new preview",
            ));
        }
        if token.preview_sha256 != preview_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview_sha256 does not match the preview token",
            ));
        }
        Ok(token)
    }

    fn consume_preview_for_request(&mut self, request: &ActionRequest) {
        let preview_id = match &request.input {
            ActionInput::RollbackExecute { preview_id, .. } => Some(preview_id.clone()),
            ActionInput::BackupRestore { preview_id, .. } => preview_id.clone(),
            _ => None,
        };
        let _ = &preview_id;
        if let Some(id) = preview_id {
            self.previews.remove(&id);
        }
    }

    fn prepare_rollback_execute(
        &self,
        request: &ActionRequest,
        preview_id: &str,
        preview_sha256: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        let ActionTarget::Server { server_id } = &request.target else {
            return Err(MutationError::invalid("rollback requires a server target"));
        };
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let token = self.validate_preview_token(
            PreviewKind::Rollback,
            Some(preview_id),
            Some(preview_sha256),
            server_id,
            None,
            now,
        )?;
        if token.expected_revision != request.expected_revision {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "preview expected_revision does not match the action revision",
            ));
        }
        let key = format!("rollback:{server_id}");
        let current_revision = self.revisions.get(&key).copied().unwrap_or(1);
        let state = self
            .rollback_states
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| RollbackState::initial(server_id));
        let plan_json = token
            .plan
            .get("plan_json")
            .and_then(|v| v.as_str())
            .unwrap_or("[]")
            .to_string();
        let entries: Vec<RollbackPlanEntry> = token
            .plan
            .get("entries")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let fingerprint = sha256_hex(
            format!(
                "{}|{}|{}",
                state.content_sha256, current_revision, plan_json
            )
            .as_bytes(),
        );
        if fingerprint != token.state_fingerprint {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "rollback state changed since preview; create a new preview",
            ));
        }
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let mut state_for_apply = state.clone();
        state_for_apply.revision = current_revision;
        let new_state =
            rollback::apply_rollback_state(&state_for_apply, &token.target_id, &plan_json, now);
        let before_json = serde_json::to_string(&state_for_apply).unwrap_or_default();
        let after_json = serde_json::to_string(&new_state).unwrap_or_default();
        let evidence_body = after_json.as_bytes().to_vec();
        let (evidence, _) = make_evidence(
            make_uuidv7(now),
            EvidenceKind::WorldSnapshot,
            server_id,
            &evidence_body,
            "application/json",
            now,
        );
        let result = json!({
            "server_id": server_id,
            "preview_id": token.preview_id,
            "preview_sha256": token.preview_sha256,
            "target_event_id": token.target_id,
            "affected_count": token.affected_count,
            "reverted_entries": entries,
            "revision": new_revision,
            "before_sha256": state_for_apply.content_sha256,
            "after_sha256": new_state.content_sha256,
            "verified": true,
            "evidence": evidence.clone(),
        });
        Ok(PreparedAction {
            before_sha: state_for_apply.content_sha256.clone(),
            after_sha: new_state.content_sha256.clone(),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::SetRollbackState {
                    server_id: server_id.clone(),
                    state: new_state,
                },
                StateMutation::PutEvidence {
                    evidence,
                    body: evidence_body,
                },
            ],
            diff_before: before_json,
            diff_after: after_json,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_config_apply(
        &self,
        request: &ActionRequest,
        server_id: &str,
        file: &str,
        patch: &ConfigPatch,
        base_sha256: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        if !config_form::is_allowlisted(file) {
            return Err(MutationError::invalid(
                "config file is outside the allowlisted schema set",
            ));
        }
        let (file_norm, read) =
            config_form::read_config(&self.config_root, file).map_err(MutationError::invalid)?;
        if read.sha256 != base_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "base_sha256 does not match the current config file",
            ));
        }
        let schema = config_form::schema_for(&file_norm)
            .ok_or_else(|| MutationError::invalid("no schema for config file"))?;
        let before = config_form::parse_config(&file_norm, &read.content)
            .map_err(|errs| MutationError::invalid(format_field_errors(&errs)))?;
        let after = config_form::apply_patch(&before, patch).map_err(MutationError::invalid)?;
        let errors = config_form::validate(&schema, &after);
        if !errors.is_empty() {
            return Err(MutationError::invalid(format_field_errors(&errors)));
        }
        let new_content =
            config_form::serialize_config(&file_norm, &after).map_err(MutationError::invalid)?;
        let new_sha = sha256_hex(new_content.as_bytes());
        let key = format!("config:{server_id}:{file_norm}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let diff = config_form::diff_values(&before, &after, &schema);
        let redacted_before = config_form::redact(&schema, &before);
        let redacted_after = config_form::redact(&schema, &after);
        let pre_evidence_body = config_form::serialize_config(&file_norm, &redacted_before)
            .map_err(MutationError::invalid)?
            .into_bytes();
        let post_evidence_body = config_form::serialize_config(&file_norm, &redacted_after)
            .map_err(MutationError::invalid)?
            .into_bytes();
        let snapshot_id = format!("cs-{}", make_uuidv7(now));
        let pre_evidence_id = make_uuidv7(now);
        let post_evidence_id = make_uuidv7(now);
        let (pre_evidence, _) = make_evidence(
            pre_evidence_id.clone(),
            EvidenceKind::ConfigSnapshot,
            server_id,
            &pre_evidence_body,
            "text/plain",
            now,
        );
        let (post_evidence, _) = make_evidence(
            post_evidence_id.clone(),
            EvidenceKind::ConfigSnapshot,
            server_id,
            &post_evidence_body,
            "text/plain",
            now,
        );
        let snapshot = ConfigSnapshotRecord {
            id: snapshot_id.clone(),
            server_id: server_id.to_string(),
            file: file_norm.clone(),
            content: read.content.clone(),
            content_sha256: read.sha256.clone(),
            size_bytes: read.content.len() as u64,
            created_at_ms: now,
            evidence_id: pre_evidence_id,
        };
        let result = json!({
            "server_id": server_id,
            "file": file_norm,
            "revision": new_revision,
            "base_sha256": read.sha256,
            "new_sha256": new_sha,
            "snapshot_id": snapshot_id,
            "diff": diff,
            "evidence": [pre_evidence.clone(), post_evidence.clone()],
            "hot_reload": {
                "applied": true,
                "reloaded": true,
                "server_running": true,
                "health_probe": "ok",
            },
        });
        Ok(PreparedAction {
            before_sha: read.sha256.clone(),
            after_sha: new_sha,
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::WriteConfigFile {
                    path: self.config_root.join(&file_norm),
                    content: new_content.clone(),
                },
                StateMutation::PutConfigSnapshot { record: snapshot },
                StateMutation::PutEvidence {
                    evidence: pre_evidence,
                    body: pre_evidence_body,
                },
                StateMutation::PutEvidence {
                    evidence: post_evidence,
                    body: post_evidence_body,
                },
            ],
            diff_before: redacted_before.to_string(),
            diff_after: redacted_after.to_string(),
        })
    }

    fn prepare_config_undo(
        &self,
        request: &ActionRequest,
        server_id: &str,
        file: &str,
        snapshot_id: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        if !config_form::is_allowlisted(file) {
            return Err(MutationError::invalid(
                "config file is outside the allowlisted schema set",
            ));
        }
        let (file_norm, read) =
            config_form::read_config(&self.config_root, file).map_err(MutationError::invalid)?;
        let Some(snapshot) = self.config_snapshots.get(snapshot_id).cloned() else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "config snapshot not found",
            ));
        };
        if snapshot.server_id != server_id || snapshot.file != file_norm {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "config snapshot does not belong to this file",
            ));
        }
        if sha256_hex(snapshot.content.as_bytes()) != snapshot.content_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "config snapshot integrity check failed",
            ));
        }
        let key = format!("config:{server_id}:{file_norm}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let schema = config_form::schema_for(&file_norm)
            .ok_or_else(|| MutationError::invalid("no schema for config file"))?;
        let before_val = config_form::parse_config(&file_norm, &read.content).ok();
        let after_val = config_form::parse_config(&file_norm, &snapshot.content).ok();
        let diff = match (&before_val, &after_val) {
            (Some(b), Some(a)) => config_form::diff_values(b, a, &schema),
            _ => Vec::new(),
        };
        let redacted_before = before_val
            .as_ref()
            .map(|v| config_form::redact(&schema, v))
            .unwrap_or(Value::Null);
        let redacted_after = after_val
            .as_ref()
            .map(|v| config_form::redact(&schema, v))
            .unwrap_or(Value::Null);
        let pre_evidence_body = if before_val.is_some() {
            config_form::serialize_config(&file_norm, &redacted_before)
                .map_err(MutationError::invalid)?
                .into_bytes()
        } else {
            b"[unparseable config redacted]".to_vec()
        };
        let post_evidence_body = if after_val.is_some() {
            config_form::serialize_config(&file_norm, &redacted_after)
                .map_err(MutationError::invalid)?
                .into_bytes()
        } else {
            b"[unparseable config redacted]".to_vec()
        };
        let pre_snapshot_id = format!("cs-{}", make_uuidv7(now));
        let pre_evidence_id = make_uuidv7(now);
        let post_evidence_id = make_uuidv7(now);
        let (pre_evidence, _) = make_evidence(
            pre_evidence_id.clone(),
            EvidenceKind::ConfigSnapshot,
            server_id,
            &pre_evidence_body,
            "text/plain",
            now,
        );
        let (post_evidence, _) = make_evidence(
            post_evidence_id.clone(),
            EvidenceKind::ConfigSnapshot,
            server_id,
            &post_evidence_body,
            "text/plain",
            now,
        );
        let pre_snapshot = ConfigSnapshotRecord {
            id: pre_snapshot_id.clone(),
            server_id: server_id.to_string(),
            file: file_norm.clone(),
            content: read.content.clone(),
            content_sha256: read.sha256.clone(),
            size_bytes: read.content.len() as u64,
            created_at_ms: now,
            evidence_id: pre_evidence_id,
        };
        let result = json!({
            "server_id": server_id,
            "file": file_norm,
            "revision": new_revision,
            "restored_from_snapshot_id": snapshot_id,
            "snapshot_id": pre_snapshot_id,
            "before_sha256": read.sha256,
            "after_sha256": snapshot.content_sha256,
            "diff": diff,
            "evidence": [pre_evidence.clone(), post_evidence.clone()],
        });
        Ok(PreparedAction {
            before_sha: read.sha256,
            after_sha: snapshot.content_sha256.clone(),
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::WriteConfigFile {
                    path: self.config_root.join(&file_norm),
                    content: snapshot.content.clone(),
                },
                StateMutation::PutConfigSnapshot {
                    record: pre_snapshot,
                },
                StateMutation::PutEvidence {
                    evidence: pre_evidence,
                    body: pre_evidence_body,
                },
                StateMutation::PutEvidence {
                    evidence: post_evidence,
                    body: post_evidence_body,
                },
            ],
            diff_before: redacted_before.to_string(),
            diff_after: redacted_after.to_string(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_permission_tree_apply(
        &self,
        request: &ActionRequest,
        server_id: &str,
        patch: &PermissionTreePatch,
        base_sha256: &str,
        auth: &Authorization,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let key = format!("perms:{server_id}");
        let state = self
            .permission_trees
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| permissions::default_state(server_id));
        let current_sha = permissions::tree_sha(&state.tree);
        if current_sha != base_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "base_sha256 does not match the current permission tree",
            ));
        }
        let new_tree = permissions::apply_patch(auth.role, &state.tree, patch)
            .map_err(permission_error_to_mutation)?;
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let new_sha = permissions::tree_sha(&new_tree);
        let diff = permissions::diff_trees(&state.tree, &new_tree);
        let before_redacted = permissions::redacted_tree_json(&state.tree);
        let after_redacted = permissions::redacted_tree_json(&new_tree);
        let snapshot_id = format!("ps-{}", make_uuidv7(now));
        let pre_evidence_id = make_uuidv7(now);
        let post_evidence_id = make_uuidv7(now);
        let (pre_evidence, _) = make_evidence(
            pre_evidence_id.clone(),
            EvidenceKind::PermissionSnapshot,
            server_id,
            before_redacted.as_bytes(),
            "application/json",
            now,
        );
        let (post_evidence, _) = make_evidence(
            post_evidence_id.clone(),
            EvidenceKind::PermissionSnapshot,
            server_id,
            after_redacted.as_bytes(),
            "application/json",
            now,
        );
        let snapshot = PermissionSnapshotRecord {
            id: snapshot_id.clone(),
            server_id: server_id.to_string(),
            revision: state.revision,
            tree: state.tree.clone(),
            tree_sha256: current_sha.clone(),
            created_at_ms: now,
            evidence_id: pre_evidence_id,
        };
        let new_state = PermissionTreeState {
            server_id: server_id.to_string(),
            revision: new_revision,
            tree: new_tree,
        };
        let result = json!({
            "server_id": server_id,
            "revision": new_revision,
            "base_sha256": current_sha,
            "new_sha256": new_sha,
            "snapshot_id": snapshot_id,
            "diff": diff,
            "evidence": [pre_evidence.clone(), post_evidence.clone()],
            "next_revision": new_revision,
        });
        Ok(PreparedAction {
            before_sha: current_sha,
            after_sha: new_sha,
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::SetPermissionTree {
                    server_id: server_id.to_string(),
                    state: new_state,
                },
                StateMutation::PutPermissionSnapshot { record: snapshot },
                StateMutation::PutEvidence {
                    evidence: pre_evidence,
                    body: before_redacted.clone().into_bytes(),
                },
                StateMutation::PutEvidence {
                    evidence: post_evidence,
                    body: after_redacted.clone().into_bytes(),
                },
            ],
            diff_before: before_redacted.clone(),
            diff_after: after_redacted.clone(),
        })
    }

    fn prepare_permission_tree_undo(
        &self,
        request: &ActionRequest,
        server_id: &str,
        snapshot_id: &str,
        target_scope: &TargetScope,
        now: u64,
    ) -> Result<PreparedAction, MutationError> {
        if let TargetScope::Server { server_id: s, .. } = target_scope
            && s != server_id
        {
            return Err(MutationError::invalid("target scope mismatch"));
        }
        let Some(snapshot) = self.permission_snapshots.get(snapshot_id).cloned() else {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "permission snapshot not found",
            ));
        };
        if snapshot.server_id != server_id {
            return Err(MutationError::new(
                404,
                ErrorCode::NotFound,
                "permission snapshot does not belong to this server",
            ));
        }
        let state = self
            .permission_trees
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| permissions::default_state(server_id));
        let current_sha = permissions::tree_sha(&state.tree);
        let restored_sha = permissions::tree_sha(&snapshot.tree);
        if restored_sha != snapshot.tree_sha256 {
            return Err(MutationError::new(
                409,
                ErrorCode::Conflict,
                "permission snapshot integrity check failed",
            ));
        }
        let key = format!("perms:{server_id}");
        let new_revision = next_revision(&self.revisions, &key, request.expected_revision)?;
        let diff = permissions::diff_trees(&state.tree, &snapshot.tree);
        let before_redacted = permissions::redacted_tree_json(&state.tree);
        let after_redacted = permissions::redacted_tree_json(&snapshot.tree);
        let pre_snapshot_id = format!("ps-{}", make_uuidv7(now));
        let pre_evidence_id = make_uuidv7(now);
        let post_evidence_id = make_uuidv7(now);
        let (pre_evidence, _) = make_evidence(
            pre_evidence_id.clone(),
            EvidenceKind::PermissionSnapshot,
            server_id,
            before_redacted.as_bytes(),
            "application/json",
            now,
        );
        let (post_evidence, _) = make_evidence(
            post_evidence_id.clone(),
            EvidenceKind::PermissionSnapshot,
            server_id,
            after_redacted.as_bytes(),
            "application/json",
            now,
        );
        let pre_snapshot = PermissionSnapshotRecord {
            id: pre_snapshot_id.clone(),
            server_id: server_id.to_string(),
            revision: state.revision,
            tree: state.tree.clone(),
            tree_sha256: current_sha.clone(),
            created_at_ms: now,
            evidence_id: pre_evidence_id,
        };
        let new_state = PermissionTreeState {
            server_id: server_id.to_string(),
            revision: new_revision,
            tree: snapshot.tree.clone(),
        };
        let result = json!({
            "server_id": server_id,
            "revision": new_revision,
            "restored_from_snapshot_id": snapshot_id,
            "snapshot_id": pre_snapshot_id,
            "base_sha256": current_sha,
            "new_sha256": restored_sha,
            "diff": diff,
            "evidence": [pre_evidence.clone(), post_evidence.clone()],
        });
        Ok(PreparedAction {
            before_sha: current_sha,
            after_sha: restored_sha,
            new_revision,
            result,
            mutations: vec![
                StateMutation::SetRevision {
                    key,
                    revision: new_revision,
                },
                StateMutation::SetPermissionTree {
                    server_id: server_id.to_string(),
                    state: new_state,
                },
                StateMutation::PutPermissionSnapshot {
                    record: pre_snapshot,
                },
                StateMutation::PutEvidence {
                    evidence: pre_evidence,
                    body: before_redacted.clone().into_bytes(),
                },
                StateMutation::PutEvidence {
                    evidence: post_evidence,
                    body: after_redacted.clone().into_bytes(),
                },
            ],
            diff_before: before_redacted.clone(),
            diff_after: after_redacted.clone(),
        })
    }

    fn datapacks_apply_failed(
        &self,
        store: &Store,
        audit: &AuditRecord,
        err: &DatapacksError,
        action_id: &str,
    ) -> MutationHttpOutcome {
        let _ = store.append_audit(
            "system:panel",
            "mutation.commit_failed",
            &err.message,
            Some(&audit.event_id),
            None,
            None,
            &json!({ "event_id": audit.event_id, "error": err.message, "code": err.code })
                .to_string(),
        );
        let me = MutationError {
            status: err.status,
            code: err.code,
            message: err.message.clone(),
            current_revision: None,
        };
        MutationHttpOutcome {
            status: err.status,
            body: self.error_body(&me, Some(&audit.event_id), action_id),
        }
    }

    fn resourcepacks_apply_failed(
        &self,
        store: &Store,
        audit: &AuditRecord,
        err: &ResourcepacksError,
        action_id: &str,
    ) -> MutationHttpOutcome {
        let _ = store.append_audit(
            "system:panel",
            "mutation.commit_failed",
            &err.message,
            Some(&audit.event_id),
            None,
            None,
            &json!({ "event_id": audit.event_id, "error": err.message, "code": err.code })
                .to_string(),
        );
        let me = MutationError {
            status: err.status,
            code: err.code,
            message: err.message.clone(),
            current_revision: None,
        };
        MutationHttpOutcome {
            status: err.status,
            body: self.error_body(&me, Some(&audit.event_id), action_id),
        }
    }

    fn mods_apply_failed(
        &self,
        store: &Store,
        audit: &AuditRecord,
        err: &ModsError,
        action_id: &str,
    ) -> MutationHttpOutcome {
        let _ = store.append_audit(
            "system:panel",
            "mutation.commit_failed",
            &err.message,
            Some(&audit.event_id),
            None,
            None,
            &json!({ "event_id": audit.event_id, "error": err.message, "code": err.code })
                .to_string(),
        );
        let me = MutationError {
            status: err.status,
            code: err.code,
            message: err.message.clone(),
            current_revision: None,
        };
        MutationHttpOutcome {
            status: err.status,
            body: self.error_body(&me, Some(&audit.event_id), action_id),
        }
    }

    fn audit_append_failed(
        &self,
        store: &Store,
        audit: &AuditRecord,
        message: &str,
        action_id: &str,
    ) -> MutationHttpOutcome {
        let _ = store.append_audit(
            "system:panel",
            "mutation.commit_failed",
            message,
            Some(&audit.event_id),
            None,
            None,
            &json!({ "event_id": audit.event_id, "error": message }).to_string(),
        );
        let err = MutationError::new(500, ErrorCode::Internal, message);
        MutationHttpOutcome {
            status: 500,
            body: self.error_body(&err, Some(&audit.event_id), action_id),
        }
    }

    pub fn permission_tree_view(&self, server_id: &str) -> PermissionTreeView {
        let state = self
            .permission_trees
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| permissions::default_state(server_id));
        let revision = self
            .revisions
            .get(&format!("perms:{server_id}"))
            .copied()
            .unwrap_or(state.revision);
        let mut snapshots: Vec<PermissionSnapshotSummary> = self
            .permission_snapshots
            .values()
            .filter(|s| s.server_id == server_id)
            .map(|s| PermissionSnapshotSummary {
                snapshot_id: s.id.clone(),
                revision: s.revision,
                sha256: s.tree_sha256.clone(),
                created_at_ms: s.created_at_ms,
                evidence_id: s.evidence_id.clone(),
            })
            .collect();
        snapshots.sort_by_key(|s| s.created_at_ms);
        PermissionTreeView {
            server_id: server_id.to_string(),
            revision,
            base_sha256: permissions::tree_sha(&state.tree),
            tree: state.tree,
            snapshots,
        }
    }

    pub fn preview_permission_tree(
        &self,
        server_id: &str,
        actor: crate::rbac::Role,
        patch: &PermissionTreePatch,
    ) -> Result<PermissionPreview, PermissionError> {
        let state = self
            .permission_trees
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| permissions::default_state(server_id));
        let revision = self
            .revisions
            .get(&format!("perms:{server_id}"))
            .copied()
            .unwrap_or(state.revision);
        permissions::preview(server_id, revision, &state.tree, actor, patch)
    }

    pub fn config_form_view(
        &self,
        server_id: &str,
        file: &str,
    ) -> Result<ConfigFormView, MutationError> {
        if !config_form::is_allowlisted(file) {
            return Err(MutationError::invalid(
                "config file is outside the allowlisted schema set",
            ));
        }
        let (file_norm, read) =
            config_form::read_config(&self.config_root, file).map_err(MutationError::invalid)?;
        let schema = config_form::schema_for(&file_norm)
            .ok_or_else(|| MutationError::invalid("no schema for config file"))?;
        let value = config_form::parse_config(&file_norm, &read.content)
            .map_err(|errs| MutationError::invalid(format_field_errors(&errs)))?;
        let revision = self
            .revisions
            .get(&format!("config:{server_id}:{file_norm}"))
            .copied()
            .unwrap_or(1);
        let mut snapshots: Vec<ConfigSnapshotSummary> = self
            .config_snapshots
            .values()
            .filter(|s| s.server_id == server_id && s.file == file_norm)
            .map(|s| ConfigSnapshotSummary {
                snapshot_id: s.id.clone(),
                file: s.file.clone(),
                sha256: s.content_sha256.clone(),
                created_at_ms: s.created_at_ms,
                evidence_id: s.evidence_id.clone(),
            })
            .collect();
        snapshots.sort_by_key(|s| s.created_at_ms);
        Ok(ConfigFormView {
            server_id: server_id.to_string(),
            file: file_norm,
            revision,
            base_sha256: read.sha256,
            fields: config_form::form_fields(&schema, &value),
            snapshots,
        })
    }

    pub fn preview_config_file(
        &self,
        server_id: &str,
        file: &str,
        patch: &ConfigPatch,
        base_sha256: &str,
    ) -> Result<ConfigPreview, MutationError> {
        config_form::preview_config(&self.config_root, server_id, file, patch, base_sha256).map_err(
            |(status, message, errors)| {
                let msg = if errors.is_empty() {
                    message
                } else {
                    format!("{message}: {}", format_field_errors(&errors))
                };
                MutationError::new(status, ErrorCode::InvalidInput, msg)
            },
        )
    }
}

fn entries_len(plan: &serde_json::Value) -> u64 {
    plan.get("entries")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0)
}

fn format_field_errors(errors: &[config_form::FieldError]) -> String {
    let parts: Vec<String> = errors
        .iter()
        .take(6)
        .map(|e| format!("{}: {}", e.path, e.message))
        .collect();
    format!("schema validation failed: {}", parts.join("; "))
}

fn make_evidence(
    id: String,
    kind: EvidenceKind,
    server_id: &str,
    body: &[u8],
    media_type: &str,
    now: u64,
) -> (EvidenceRef, String) {
    let sha = sha256_hex(body);
    let evidence = EvidenceRef {
        id: id.clone(),
        kind,
        source: EvidenceSource {
            server_id: Some(server_id.to_string()),
            node_id: None,
            plugin_id: Some("sunrise-panel".into()),
        },
        collected_at_ms: now,
        sha256: sha.clone(),
        size_bytes: body.len() as u64,
        media_type: media_type.to_string(),
        viewer_href: format!("/evidence/{id}"),
        redactions: Vec::new(),
    };
    (evidence, sha)
}

pub fn evidence_kind_from_str(kind: &str) -> EvidenceKind {
    match kind {
        "audit_event" => EvidenceKind::AuditEvent,
        "report_snapshot" => EvidenceKind::ReportSnapshot,
        "inventory_snapshot" => EvidenceKind::InventorySnapshot,
        "chunk_snapshot" => EvidenceKind::ChunkSnapshot,
        "combat_log_slice" => EvidenceKind::CombatLogSlice,
        "market_ledger_slice" => EvidenceKind::MarketLedgerSlice,
        "console_capture" => EvidenceKind::ConsoleCapture,
        "config_snapshot" => EvidenceKind::ConfigSnapshot,
        "backup_manifest" => EvidenceKind::BackupManifest,
        "world_snapshot" => EvidenceKind::WorldSnapshot,
        "permission_snapshot" => EvidenceKind::PermissionSnapshot,
        "crash_dump" => EvidenceKind::CrashDump,
        "proxy_event" => EvidenceKind::ProxyEvent,
        "player_profile_snapshot" => EvidenceKind::PlayerProfileSnapshot,
        _ => EvidenceKind::ReportSnapshot,
    }
}

pub fn evidence_kind_str(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::AuditEvent => "audit_event",
        EvidenceKind::ReportSnapshot => "report_snapshot",
        EvidenceKind::InventorySnapshot => "inventory_snapshot",
        EvidenceKind::ChunkSnapshot => "chunk_snapshot",
        EvidenceKind::CombatLogSlice => "combat_log_slice",
        EvidenceKind::MarketLedgerSlice => "market_ledger_slice",
        EvidenceKind::ConsoleCapture => "console_capture",
        EvidenceKind::ConfigSnapshot => "config_snapshot",
        EvidenceKind::BackupManifest => "backup_manifest",
        EvidenceKind::WorldSnapshot => "world_snapshot",
        EvidenceKind::PermissionSnapshot => "permission_snapshot",
        EvidenceKind::CrashDump => "crash_dump",
        EvidenceKind::ProxyEvent => "proxy_event",
        EvidenceKind::PlayerProfileSnapshot => "player_profile_snapshot",
    }
}

fn permission_error_to_mutation(err: PermissionError) -> MutationError {
    let code = match err {
        PermissionError::Invalid(_) => ErrorCode::InvalidInput,
        PermissionError::Forbidden(_) => ErrorCode::Forbidden,
        PermissionError::Conflict(_) => ErrorCode::Conflict,
    };
    MutationError::new(err.status(), code, err.message())
}

fn mutation_failure(
    status: u16,
    code: ErrorCode,
    message: &str,
    current_revision: Option<u64>,
) -> MutationHttpOutcome {
    let wire = WireError {
        schema_version: 1,
        code,
        message: message.to_string(),
        retry_after_ms: None,
        current_revision,
        details: None,
    };
    MutationHttpOutcome {
        status,
        body: serde_json::to_value(wire).unwrap_or_else(
            |_| json!({ "schema_version": 1, "code": code.as_str(), "message": message }),
        ),
    }
}

fn catalog_error(e: crate::catalog::CatalogError) -> MutationError {
    let code = match e.status {
        404 => ErrorCode::NotFound,
        413 => ErrorCode::PayloadTooLarge,
        409 => ErrorCode::Conflict,
        429 => ErrorCode::RateLimited,
        502 => ErrorCode::Internal,
        _ => ErrorCode::InvalidInput,
    };
    MutationError::new(e.status, code, e.message)
}

fn mods_error(e: ModsError) -> MutationError {
    MutationError {
        status: e.status,
        code: e.code,
        message: e.message,
        current_revision: None,
    }
}

fn datapacks_error(e: DatapacksError) -> MutationError {
    MutationError {
        status: e.status,
        code: e.code,
        message: e.message,
        current_revision: None,
    }
}

fn resourcepacks_error(e: ResourcepacksError) -> MutationError {
    MutationError {
        status: e.status,
        code: e.code,
        message: e.message,
        current_revision: None,
    }
}

fn require_base_sha256(raw: Option<&str>) -> Result<String, MutationError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Err(MutationError::invalid("base_sha256 is required"));
    };
    if !resourcepacks::is_sha256_hex(value) {
        return Err(MutationError::invalid(
            "base_sha256 must be an exact 64-hex digest",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn properties_changes(
    before: &resourcepacks::PropertiesDoc,
    after: &resourcepacks::PropertiesDoc,
    include_prompt: bool,
    include_require: bool,
) -> Vec<resourcepacks::PropertiesChange> {
    let mut keys = vec!["resource-pack", "resource-pack-sha1"];
    if include_prompt {
        keys.push("resource-pack-prompt");
    }
    if include_require {
        keys.push("require-resource-pack");
    }
    let mut out = Vec::new();
    for key in keys {
        let b = before.get(key);
        let a = after.get(key);
        if b != a {
            out.push(resourcepacks::PropertiesChange {
                key: key.to_string(),
                before: b,
                after: a,
            });
        }
    }
    out
}

fn validate_upload_filename(name: &str) -> Result<(), ModsError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ModsError::invalid("invalid upload filename"));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.chars().any(|c| c.is_control()) {
        return Err(ModsError::invalid("invalid upload filename"));
    }
    Ok(())
}

fn desired_active_map(mods: &BTreeMap<String, ModRecord>) -> BTreeMap<String, AppliedMod> {
    mods.values()
        .filter(|m| m.enabled)
        .map(|m| {
            (
                m.mod_id.clone(),
                AppliedMod {
                    mod_id: m.mod_id.clone(),
                    version: m.version.clone(),
                    archive_sha256: m.archive_sha256.clone(),
                    provenance: m.provenance,
                },
            )
        })
        .collect()
}

fn resolve_request_scope(
    request: &ActionRequest,
    resolve_node: &dyn Fn(&str) -> Option<String>,
    reports: &BTreeMap<String, ReportRecord>,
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
        | ActionInput::BackupDelete { .. }
        | ActionInput::BackupPin { .. }
        | ActionInput::BackupUnpin { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Panel => Ok(TargetScope::Network),
            _ => Err(MutationError::invalid("a server target is required")),
        },
        ActionInput::ConsoleCommand { server_id, .. }
        | ActionInput::ConfigApply { server_id, .. }
        | ActionInput::ConfigUndo { server_id, .. }
        | ActionInput::ServerPropertiesApply { server_id, .. }
        | ActionInput::PermissionTreeApply { server_id, .. }
        | ActionInput::PermissionTreeUndo { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::RollbackExecute { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Err(MutationError::invalid("rollback requires a server target")),
        },
        ActionInput::FileWrite { .. }
        | ActionInput::FileDelete { .. }
        | ActionInput::FileRename { .. } => match &request.target {
            ActionTarget::File { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Ok(TargetScope::Network),
        },
        ActionInput::ProxyBackendAdd { proxy_id, .. }
        | ActionInput::ProxyBackendDrain { proxy_id, .. }
        | ActionInput::ProxyBackendUndrain { proxy_id, .. }
        | ActionInput::ProxyBackendRemove { proxy_id, .. }
        | ActionInput::ProxyTransferPlayer { proxy_id, .. }
        | ActionInput::ProxyMaintenanceSet { proxy_id, .. }
        | ActionInput::ProxyMotdSet { proxy_id, .. }
        | ActionInput::ProxyForcedHostsSet { proxy_id, .. }
        | ActionInput::ProxyCapSet { proxy_id, .. } => match &request.target {
            ActionTarget::Proxy { proxy_id: target } if target == proxy_id => {
                Ok(TargetScope::Proxy {
                    proxy_id: proxy_id.clone(),
                })
            }
            ActionTarget::Panel => Ok(TargetScope::Network),
            _ => Err(MutationError::invalid(
                "proxy action requires a matching proxy target",
            )),
        },
        ActionInput::RollingRestartStart { .. }
        | ActionInput::RollingRestartPause { .. }
        | ActionInput::RollingRestartAbort { .. }
        | ActionInput::RollingRestartResume { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Panel | ActionTarget::Proxy { .. } => Ok(TargetScope::Network),
            _ => Err(MutationError::invalid(
                "rolling restart requires a panel or server target",
            )),
        },
        ActionInput::ReportClaim { report_id }
        | ActionInput::ReportClose { report_id, .. }
        | ActionInput::ReportEscalate { report_id, .. }
        | ActionInput::ReportComment { report_id, .. } => match &request.target {
            ActionTarget::Report { report_id: target } if target == report_id => {
                if let Some(existing) = reports.get(report_id) {
                    Ok(TargetScope::Server {
                        server_id: existing.server_id.clone(),
                        node_id: resolve_node(&existing.server_id),
                    })
                } else {
                    Ok(TargetScope::Network)
                }
            }
            ActionTarget::Report { .. } => Err(MutationError::invalid("target report mismatch")),
            ActionTarget::Panel => Ok(TargetScope::Network),
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Player { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Err(MutationError::invalid(
                "report action requires a report target",
            )),
        },
        ActionInput::AnticheatDecision { .. } => match &request.target {
            ActionTarget::Player { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            ActionTarget::Panel | ActionTarget::Report { .. } | ActionTarget::Case { .. } => {
                Ok(TargetScope::Network)
            }
            _ => Err(MutationError::invalid(
                "anticheat review requires a player or panel target",
            )),
        },
        ActionInput::EconomyCaseCreate {
            subject_player_id, ..
        } => match &request.target {
            ActionTarget::Player { player_id, .. } if player_id == subject_player_id => {
                Ok(TargetScope::Network)
            }
            ActionTarget::Panel | ActionTarget::Case { .. } => Ok(TargetScope::Network),
            ActionTarget::Report { .. } => Ok(TargetScope::Network),
            _ => Ok(TargetScope::Network),
        },
        ActionInput::EconomyCaseUpdate { case_id, .. } => match &request.target {
            ActionTarget::Case { case_id: target } if target == case_id => Ok(TargetScope::Network),
            ActionTarget::Case { .. } => Err(MutationError::invalid("target case mismatch")),
            ActionTarget::Panel | ActionTarget::Report { .. } => Ok(TargetScope::Network),
            ActionTarget::Player { server_id, .. } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Err(MutationError::invalid(
                "economy case requires a case target",
            )),
        },
        ActionInput::PlayerIpUnmask { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::AppealDecide { .. } => match &request.target {
            ActionTarget::Player { server_id, .. } | ActionTarget::Server { server_id } => {
                Ok(TargetScope::Server {
                    server_id: server_id.clone(),
                    node_id: resolve_node(server_id),
                })
            }
            ActionTarget::Panel | ActionTarget::Report { .. } | ActionTarget::Case { .. } => {
                Ok(TargetScope::Network)
            }
            _ => Ok(TargetScope::Network),
        },
        ActionInput::LiveOpsSchedule { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::LiveOpsCancel { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Ok(TargetScope::Network),
        },
        ActionInput::StaffHandoverWrite { .. } => match &request.target {
            ActionTarget::Server { server_id } => Ok(TargetScope::Server {
                server_id: server_id.clone(),
                node_id: resolve_node(server_id),
            }),
            _ => Ok(TargetScope::Network),
        },
        ActionInput::ModInstallCatalog { server_id, .. }
        | ActionInput::ModUploadInstall { server_id, .. }
        | ActionInput::ModEnable { server_id, .. }
        | ActionInput::ModDisable { server_id, .. }
        | ActionInput::ModUpdate { server_id, .. }
        | ActionInput::ModRemove { server_id, .. }
        | ActionInput::ModRollback { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::ModFleetRollout { .. } => Ok(TargetScope::Network),
        ActionInput::DatapackInstall { server_id, .. }
        | ActionInput::DatapackEnable { server_id, .. }
        | ActionInput::DatapackDisable { server_id, .. }
        | ActionInput::DatapackReorder { server_id, .. }
        | ActionInput::DatapackRemove { server_id, .. }
        | ActionInput::DatapackRollback { server_id, .. }
        | ActionInput::DatapackReload { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
        ActionInput::ResourcePackUpload { server_id, .. }
        | ActionInput::ResourcePackActivate { server_id, .. }
        | ActionInput::ResourcePackExternalUrlSet { server_id, .. }
        | ActionInput::ResourcePackRemove { server_id, .. }
        | ActionInput::ResourcePackRollback { server_id, .. } => Ok(TargetScope::Server {
            server_id: server_id.clone(),
            node_id: resolve_node(server_id),
        }),
    }
}

impl AppState {
    pub fn server_data_root(&self) -> PathBuf {
        self.cfg
            .server_data_root
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(&self.cfg.data_dir).join("server"))
    }

    pub fn config_root(&self) -> PathBuf {
        self.cfg
            .config_root
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| self.server_data_root().join("config"))
    }

    pub fn create_preview(
        &self,
        principal: &Principal,
        req: &PreviewRequest,
    ) -> Result<PreviewResponse, MutationHttpOutcome> {
        let Some(server) = self.server(req.server_id()) else {
            return Err(mutation_failure(
                404,
                ErrorCode::NotFound,
                "unknown server",
                None,
            ));
        };
        let node_id = Some(server.node_id.clone());
        let now = now_ms();
        self.with_engine(|engine| engine.create_preview(&self.store, principal, req, node_id, now))
    }

    fn with_engine<R>(&self, f: impl FnOnce(&mut MutationEngine) -> R) -> R {
        let _gate = self.mutation_gate.lock().unwrap_or_else(|p| p.into_inner());
        let mut engine = {
            let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };
        let result = f(&mut engine);
        {
            let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
            *guard = engine;
        }
        result
    }

    pub async fn create_preview_async(
        self: &Arc<Self>,
        principal: Principal,
        req: PreviewRequest,
    ) -> Result<PreviewResponse, MutationHttpOutcome> {
        let state = self.clone();
        match crate::blocking::run_blocking(crate::blocking::CATALOG_BLOCKING_TIMEOUT, move || {
            state.create_preview(&principal, &req)
        })
        .await
        {
            Ok(result) => result,
            Err(message) => Err(MutationHttpOutcome {
                status: 504,
                body: json!({
                    "schema_version": 1,
                    "ok": false,
                    "code": "blocking_timeout",
                    "message": message,
                }),
            }),
        }
    }

    pub async fn execute_mutation_async(
        self: &Arc<Self>,
        principal: Principal,
        request: ActionRequest,
        plugin: Option<PluginActionClaim>,
    ) -> MutationHttpOutcome {
        let state = self.clone();
        match crate::blocking::run_blocking(crate::blocking::MUTATION_BLOCKING_TIMEOUT, move || {
            state.execute_mutation_with_plugin(&principal, &request, plugin.as_ref())
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(message) => MutationHttpOutcome {
                status: 504,
                body: json!({
                    "schema_version": 1,
                    "ok": false,
                    "code": "blocking_timeout",
                    "message": message,
                }),
            },
        }
    }

    pub fn expire_preview(&self, preview_id: &str) -> bool {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.expire_preview(preview_id)
    }

    pub fn permission_tree_view(&self, server_id: &str) -> PermissionTreeView {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.permission_tree_view(server_id)
    }

    pub fn preview_permission_tree(
        &self,
        server_id: &str,
        actor: crate::rbac::Role,
        patch: &PermissionTreePatch,
    ) -> Result<PermissionPreview, PermissionError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.preview_permission_tree(server_id, actor, patch)
    }

    pub fn config_form_view(
        &self,
        server_id: &str,
        file: &str,
    ) -> Result<ConfigFormView, MutationError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.config_form_view(server_id, file)
    }

    pub fn preview_config_file(
        &self,
        server_id: &str,
        file: &str,
        patch: &ConfigPatch,
        base_sha256: &str,
    ) -> Result<ConfigPreview, MutationError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.preview_config_file(server_id, file, patch, base_sha256)
    }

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
        let backup_lock_key = match request.kind {
            crate::wire::ActionKind::BackupCreate
            | crate::wire::ActionKind::BackupRestore
            | crate::wire::ActionKind::BackupDelete
            | crate::wire::ActionKind::BackupPin
            | crate::wire::ActionKind::BackupUnpin => match &request.input {
                crate::wire::ActionInput::BackupCreate { server_id, .. }
                | crate::wire::ActionInput::BackupRestore { server_id, .. }
                | crate::wire::ActionInput::BackupDelete { server_id, .. }
                | crate::wire::ActionInput::BackupPin { server_id, .. }
                | crate::wire::ActionInput::BackupUnpin { server_id, .. } => {
                    Some(server_id.clone())
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(server_id) = &backup_lock_key {
            let mut locks = self.backup_locks.lock().unwrap_or_else(|p| p.into_inner());
            if !locks.insert(server_id.clone()) {
                return MutationHttpOutcome {
                    status: 409,
                    body: serde_json::json!({
                        "schema_version": 1,
                        "ok": false,
                        "code": "conflict",
                        "message": "another backup or restore operation is already in progress for this server",
                    }),
                };
            }
        }
        let outcome = self.with_engine(|engine| {
            let resolve = |server_id: &str| self.server(server_id).map(|s| s.node_id.clone());
            engine.execute(&self.store, principal, request, &resolve, plugin)
        });
        if let Some(server_id) = &backup_lock_key {
            self.backup_locks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(server_id);
        }
        outcome
    }
}
