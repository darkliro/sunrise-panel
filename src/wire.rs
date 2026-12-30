//! Read-only panel wire contract (spec §4) with fail-closed cap validation.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::config_form::ConfigPatch;
use crate::permissions::PermissionTreePatch;

pub const PANEL_WIRE_VERSION: u16 = 1;
pub const MAX_WIDGETS_PER_PANEL: usize = 32;
pub const MAX_ACTIONS_PER_PANEL: usize = 32;
pub const MAX_LINKS_PER_PANEL: usize = 16;
pub const MAX_EVIDENCE_REFS_PER_WIDGET: usize = 32;
pub const MAX_PANEL_TITLE_BYTES: usize = 128;
pub const MAX_PANEL_DESCRIPTION_BYTES: usize = 512;
pub const MAX_TABLE_COLUMNS: usize = 16;
pub const MAX_TABLE_ROWS: usize = 200;
pub const MAX_TABLE_CELL_BYTES: usize = 512;
pub const MAX_INVENTORY_SLOTS: usize = 256;
pub const MAX_TIMESERIES_SERIES: usize = 8;
pub const MAX_TIMESERIES_POINTS: usize = 720;
pub const MAX_CHUNK_HEATMAP_CELLS: usize = 4096;
pub const MAX_TIMELINE_ENTRIES: usize = 100;
pub const MAX_DIFF_OPS: usize = 200;
pub const MAX_KEYVALUE_ENTRIES: usize = 100;
pub const MAX_LOGFEED_LINES: usize = 500;

pub type PanelId = String;
pub type WidgetId = String;
pub type PlayerId = String;
pub type TimestampMs = u64;
pub type Revision = u64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRef {
    Network,
    Node { node_id: String },
    Server { server_id: String },
    Proxy { proxy_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Warn,
    Crit,
    Unknown,
}

impl HealthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Crit => "crit",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Emphasis {
    Normal,
    Primary,
    Warn,
    Crit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DisplayValue {
    Text { text: String },
    Integer { value: i64 },
    Number { value: f64 },
    Bytes { value: u64 },
    DurationMs { value: u64 },
    Percent { value: f64 },
    Ratio { num: u64, den: u64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelDescriptor {
    pub schema_version: u16,
    pub panel_id: PanelId,
    pub plugin_id: String,
    pub scope: ScopeRef,
    pub title: String,
    pub description: Option<String>,
    pub revision: Revision,
    pub generated_at_ms: TimestampMs,
    pub widgets: Vec<PanelWidget>,
    #[serde(default)]
    pub actions: Vec<PanelAction>,
    #[serde(default)]
    pub links: Vec<PanelLink>,
    #[serde(default)]
    pub requested_permissions: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetCommon {
    pub id: WidgetId,
    pub title: String,
    pub help: Option<String>,
    pub layout: WidgetLayout,
    pub emphasis: Emphasis,
    pub updated_at_ms: TimestampMs,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetLayout {
    pub col_span: u8,
    pub min_rows: u8,
    pub order: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PanelWidget {
    StatCard(StatCard),
    Gauge(Gauge),
    TimeSeries(TimeSeries),
    Table(Table),
    InventoryGrid(InventoryGrid),
    ChunkHeatmap(ChunkHeatmap),
    TimelineDiff(TimelineDiff),
    KeyValue(KeyValue),
    LogFeed(LogFeed),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatCard {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub value: DisplayValue,
    pub status: HealthStatus,
    pub trend: Option<Trend>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trend {
    pub direction: TrendDirection,
    pub delta: Option<f64>,
    pub delta_unit: Option<String>,
    pub window_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrendDirection {
    Up,
    Down,
    Flat,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gauge {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub value: f64,
    pub min: f64,
    pub max: f64,
    pub unit: String,
    #[serde(default)]
    pub thresholds: Vec<GaugeThreshold>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaugeThreshold {
    pub upper: f64,
    pub status: HealthStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeSeries {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub window_secs: u32,
    pub resolution_secs: u32,
    pub downsample: DownsampleMode,
    pub y_min: Option<f64>,
    pub y_max: Option<f64>,
    #[serde(default)]
    pub thresholds: Vec<SeriesThreshold>,
    pub series: Vec<Series>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownsampleMode {
    None,
    Avg,
    Min,
    Max,
    Lttb,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Series {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub points: Vec<Sample>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub t_ms: TimestampMs,
    pub v: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeriesThreshold {
    pub series_id: String,
    pub upper: f64,
    pub status: HealthStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub columns: Vec<TableColumn>,
    pub rows: Vec<TableRow>,
    pub total_rows: u64,
    pub row_key: String,
    pub page: PageInfo,
    pub selectable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableColumn {
    pub id: String,
    pub label: String,
    pub kind: ColumnKind,
    pub align: ColumnAlign,
    pub width_hint: Option<u8>,
    pub sortable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnKind {
    Text,
    Number,
    Timestamp,
    Status,
    Player,
    Link,
    Badge,
    Bytes,
    DurationMs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnAlign {
    Start,
    End,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableRow {
    pub key: String,
    pub cells: Vec<CellValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CellValue {
    Text { text: String },
    Number { value: f64 },
    Integer { value: i64 },
    TimestampMs { value: TimestampMs },
    Bytes { value: u64 },
    DurationMs { value: u64 },
    Status { status: HealthStatus, label: String },
    PlayerRef { player_id: PlayerId, name: String },
    Link { link: PanelLink },
    Badge { label: String, tone: Emphasis },
    Empty,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageInfo {
    pub cursor: Option<String>,
    pub has_more: bool,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryGrid {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub container: ContainerRef,
    pub source: InventorySource,
    pub revision: Revision,
    pub capacity: u16,
    pub slots: Vec<InventorySlot>,
    pub editable: bool,
    pub edit_action_id: Option<String>,
    pub captured_at_ms: TimestampMs,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContainerRef {
    PlayerInventory {
        player_id: PlayerId,
    },
    PlayerEnderChest {
        player_id: PlayerId,
    },
    PlayerArmor {
        player_id: PlayerId,
    },
    BlockContainer {
        dimension: String,
        x: i32,
        y: i32,
        z: i32,
        block_entity: Option<String>,
    },
    ModdedCustom {
        container_id: String,
        capacity: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InventorySource {
    Live {
        server_id: String,
        node_id: String,
    },
    OfflineSnapshot {
        evidence_id: String,
        server_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventorySlot {
    pub index: u16,
    pub item: Option<ItemStack>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemStack {
    pub item_id: String,
    pub count: u16,
    pub display_name: Option<String>,
    pub durability: Option<Durability>,
    pub custom_model_data: Option<i32>,
    #[serde(default)]
    pub lore_preview: Vec<String>,
    pub nbt: NbtView,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Durability {
    pub damage: u32,
    pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NbtView {
    pub bytes: u32,
    pub sha256: String,
    pub preview: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkHeatmap {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub dimension: String,
    pub center: ChunkPos,
    pub radius_chunks: u16,
    pub metric: HeatmapMetric,
    pub max_value: f64,
    #[serde(default)]
    pub legend: Vec<LegendBucket>,
    pub cells: Vec<HeatCell>,
    pub selected_chunk: Option<ChunkPos>,
    pub report_panel_id: Option<PanelId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeatmapMetric {
    Composite,
    Entities,
    BlockEntities,
    Tickets,
    Players,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkPos {
    pub x: i32,
    pub z: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeatCell {
    pub x: i32,
    pub z: i32,
    pub value: f64,
    pub entities: u32,
    pub block_entities: u32,
    pub tickets: u32,
    pub players: u16,
    pub forced: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegendBucket {
    pub min: f64,
    pub max: f64,
    pub label: String,
    pub status: HealthStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineDiff {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub window_start_ms: TimestampMs,
    pub window_end_ms: TimestampMs,
    pub entries: Vec<TimelineEntry>,
    pub truncated: bool,
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub source_status: Vec<EvidenceSourceStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineEntry {
    pub id: String,
    pub ts_ms: TimestampMs,
    pub kind: TimelineEntryKind,
    pub severity: HealthStatus,
    pub actor: Option<ActorRef>,
    pub summary: String,
    pub target: Option<ScopeRef>,
    #[serde(default)]
    pub diff: Vec<DiffOp>,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineEntryKind {
    Audit,
    ConfigChange,
    Crash,
    Backup,
    Deploy,
    PluginFault,
    ProxyEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorRef {
    pub kind: ActorKind,
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Network,
    User,
    System,
    Plugin,
    Node,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffOp {
    pub path: String,
    pub op: DiffOpKind,
    pub before: Option<String>,
    pub after: Option<String>,
    #[serde(default)]
    pub redacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffOpKind {
    Add,
    Remove,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValue {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub entries: Vec<KeyValueEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValueEntry {
    pub key: String,
    pub label: String,
    pub value: DisplayValue,
    pub status: Option<HealthStatus>,
    pub link: Option<PanelLink>,
    pub copyable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogFeed {
    #[serde(flatten)]
    pub common: WidgetCommon,
    pub lines: Vec<LogLine>,
    pub cursor: Option<String>,
    pub follow: bool,
    pub redaction_notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLine {
    pub seq: u64,
    pub ts_ms: TimestampMs,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelAction {
    pub action_id: String,
    pub label: String,
    pub kind: ActionKind,
    pub target: ActionTarget,
    pub input: ActionInputSpec,
    pub danger: DangerLevel,
    #[serde(default)]
    pub refresh_widget_ids: Vec<WidgetId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DangerLevel {
    Low,
    Medium,
    High,
    Destructive,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionTarget {
    Panel,
    Server {
        server_id: String,
    },
    Node {
        node_id: String,
    },
    Proxy {
        proxy_id: String,
    },
    Player {
        server_id: String,
        player_id: PlayerId,
    },
    Container {
        server_id: String,
        container: ContainerRef,
    },
    File {
        server_id: String,
        path: String,
    },
    Backup {
        server_id: String,
        backup_id: String,
    },
    Config {
        server_id: String,
        file: String,
    },
    Report {
        report_id: String,
    },
    Case {
        case_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionInputSpec {
    pub fields: Vec<ActionFieldSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionFieldSpec {
    pub name: String,
    pub label: String,
    pub field: FieldKind,
    pub required: bool,
    pub max_bytes: Option<u32>,
    #[serde(default)]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    MultilineText,
    Integer,
    Bool,
    Enum,
    DurationSecs,
    PlayerRef,
    SlotIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    InventorySlotEdit,
    ServerLifecycle,
    ConsoleCommand,
    ModerationWarn,
    ModerationKick,
    ModerationMute,
    ModerationTempban,
    ModerationBan,
    ModerationUnban,
    AnnouncementSend,
    FileWrite,
    FileDelete,
    FileRename,
    FileUploadCommit,
    BackupCreate,
    #[serde(rename = "backup_restore", alias = "backup_rollback")]
    BackupRestore,
    BackupDelete,
    BackupPin,
    BackupUnpin,
    CronUpsert,
    CronDelete,
    CronRunNow,
    RollbackExecute,
    ConfigApply,
    ConfigUndo,
    PermissionTreeApply,
    PermissionTreeUndo,
    ProxyBackendAdd,
    ProxyBackendDrain,
    ProxyBackendUndrain,
    ProxyBackendRemove,
    ProxyTransferPlayer,
    ProxyMaintenanceSet,
    ProxyMotdSet,
    ProxyForcedHostsSet,
    ProxyCapSet,
    RollingRestartStart,
    RollingRestartPause,
    RollingRestartAbort,
    RollingRestartResume,
    ReportClaim,
    ReportClose,
    ReportEscalate,
    ReportComment,
    AnticheatDecision,
    EconomyCaseCreate,
    EconomyCaseUpdate,
    PlayerIpUnmask,
    AppealDecide,
    #[serde(rename = "liveops_schedule", alias = "live_ops_schedule")]
    LiveOpsSchedule,
    #[serde(rename = "liveops_cancel", alias = "live_ops_cancel")]
    LiveOpsCancel,
    StaffHandoverWrite,
    ModInstallCatalog,
    ModUploadInstall,
    ModEnable,
    ModDisable,
    ModUpdate,
    ModRemove,
    ModRollback,
    ModFleetRollout,
    DatapackInstall,
    DatapackEnable,
    DatapackDisable,
    DatapackReorder,
    DatapackRemove,
    DatapackRollback,
    DatapackReload,
    ResourcePackUpload,
    ResourcePackActivate,
    ResourcePackExternalUrlSet,
    ResourcePackRemove,
    ResourcePackRollback,
    ServerPropertiesApply,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelLink {
    pub link_id: String,
    pub label: String,
    pub target: LinkTarget,
    pub icon: Option<IconName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IconName {
    Generic,
    Chart,
    Server,
    Disk,
    Alert,
    Audit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkTarget {
    Panel {
        panel_id: PanelId,
        #[serde(default)]
        params: Vec<LinkParam>,
    },
    Route {
        path: String,
    },
    External {
        url: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkParam {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub id: String,
    pub kind: EvidenceKind,
    pub source: EvidenceSource,
    pub collected_at_ms: TimestampMs,
    pub sha256: String,
    pub size_bytes: u64,
    pub media_type: String,
    pub viewer_href: String,
    #[serde(default)]
    pub redactions: Vec<Redaction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    AuditEvent,
    ReportSnapshot,
    InventorySnapshot,
    ChunkSnapshot,
    CombatLogSlice,
    MarketLedgerSlice,
    ConsoleCapture,
    ConfigSnapshot,
    BackupManifest,
    WorldSnapshot,
    PermissionSnapshot,
    CrashDump,
    ProxyEvent,
    PlayerProfileSnapshot,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSource {
    pub server_id: Option<String>,
    pub node_id: Option<String>,
    pub plugin_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Redaction {
    IpAddress,
    SecretToken,
    PlayerPrivateMessage,
    Email,
    Custom { label: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSourceStatus {
    pub source: EvidenceSource,
    pub state: SourceState,
    pub captured_at_ms: Option<TimestampMs>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceState {
    Available,
    Unavailable { reason: String },
}

/// Strip control characters, ANSI escapes and bidi overrides; cap by char count.
pub fn clean_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for ch in input.chars() {
        if count >= max_chars {
            break;
        }
        let blocked = ch.is_control()
            || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{feff}')
            || ('\u{e000}'..='\u{f8ff}').contains(&ch);
        if !blocked {
            out.push(ch);
            count += 1;
        }
    }
    out
}

pub fn valid_id(id: &str, max: usize) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    id.len() <= max
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_evidence(e: &EvidenceRef) -> Result<(), String> {
    if e.id.is_empty() || e.id.len() > 64 {
        return Err("evidence id invalid".into());
    }
    if !hex64(&e.sha256) {
        return Err("evidence sha256 invalid".into());
    }
    let href_ok = e.viewer_href.starts_with("/evidence/")
        && e.viewer_href.len() == "/evidence/".len() + 36
        && e.viewer_href["/evidence/".len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-');
    if !href_ok {
        return Err("evidence viewer_href invalid".into());
    }
    if !matches!(
        e.media_type.as_str(),
        "application/json" | "text/plain" | "application/gzip"
    ) {
        return Err("evidence media_type not allowlisted".into());
    }
    Ok(())
}

fn valid_common(c: &WidgetCommon, widget_ids: &mut HashSet<String>) -> Result<(), String> {
    if !valid_id(&c.id, 48) {
        return Err(format!("widget id invalid: {}", c.id));
    }
    if !widget_ids.insert(c.id.clone()) {
        return Err(format!("duplicate widget id: {}", c.id));
    }
    if c.title.len() > MAX_PANEL_TITLE_BYTES {
        return Err("widget title too long".into());
    }
    if c.help
        .as_deref()
        .is_some_and(|h| h.len() > MAX_PANEL_DESCRIPTION_BYTES)
    {
        return Err("widget help too long".into());
    }
    if !(1..=12).contains(&c.layout.col_span) || !(2..=12).contains(&c.layout.min_rows) {
        return Err("widget layout out of range".into());
    }
    if c.evidence.len() > MAX_EVIDENCE_REFS_PER_WIDGET {
        return Err("too many evidence refs".into());
    }
    for e in &c.evidence {
        valid_evidence(e)?;
    }
    Ok(())
}

fn valid_link(link: &PanelLink, external_hosts: &[String]) -> Result<(), String> {
    if !valid_id(&link.link_id, 48) {
        return Err("link id invalid".into());
    }
    if link.label.len() > 64 {
        return Err("link label too long".into());
    }
    match &link.target {
        LinkTarget::Route { path } => {
            let bad = !path.starts_with('/')
                || path.starts_with("//")
                || path.contains("..")
                || path.contains('\\')
                || path.chars().any(|c| c.is_control() || c.is_whitespace());
            if bad {
                return Err("route link path rejected".into());
            }
        }
        LinkTarget::External { url } => {
            let rest = url
                .strip_prefix("https://")
                .ok_or("external links must be https")?;
            let host = rest.split('/').next().unwrap_or("");
            if host.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err("external link malformed".into());
            }
            if !external_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                return Err(format!("external host not allowlisted: {host}"));
            }
        }
        LinkTarget::Panel { panel_id, params } => {
            if !valid_id(panel_id, 64) || params.len() > 8 {
                return Err("panel link invalid".into());
            }
            for p in params {
                if p.key.len() > 128 || p.value.len() > 128 {
                    return Err("panel link param too long".into());
                }
            }
        }
    }
    Ok(())
}

fn valid_widget(w: &PanelWidget, external_hosts: &[String]) -> Result<(), String> {
    match w {
        PanelWidget::StatCard(s) => {
            if let DisplayValue::Number { value } = s.value
                && !value.is_finite()
            {
                return Err("non-finite stat value".into());
            }
            if let Some(t) = &s.trend {
                if !(60..=86400).contains(&t.window_secs) {
                    return Err("trend window_secs out of range".into());
                }
                if t.delta.is_some_and(|d| !d.is_finite()) {
                    return Err("non-finite trend delta".into());
                }
                if t.delta_unit.as_deref().is_some_and(|u| u.len() > 32) {
                    return Err("trend delta_unit too long".into());
                }
            }
        }
        PanelWidget::Gauge(g) => {
            if !g.value.is_finite() || !g.min.is_finite() || !g.max.is_finite() || g.max <= g.min {
                return Err("gauge bounds invalid".into());
            }
            if g.unit.len() > 32 || g.thresholds.len() > 4 {
                return Err("gauge unit/thresholds invalid".into());
            }
            if g.thresholds.iter().any(|t| !t.upper.is_finite()) {
                return Err("gauge threshold non-finite".into());
            }
        }
        PanelWidget::TimeSeries(ts) => {
            if ts.resolution_secs == 0 || ts.series.len() > MAX_TIMESERIES_SERIES {
                return Err("timeseries series/resolution invalid".into());
            }
            if ts.thresholds.len() > 8 {
                return Err("timeseries thresholds too many".into());
            }
            for v in [ts.y_min, ts.y_max].into_iter().flatten() {
                if !v.is_finite() {
                    return Err("timeseries bound non-finite".into());
                }
            }
            let mut seen = HashSet::new();
            for series in &ts.series {
                if series.id.len() > 48 || series.label.len() > 64 || series.unit.len() > 32 {
                    return Err("series label/id too long".into());
                }
                if !seen.insert(series.id.clone()) {
                    return Err("duplicate series id".into());
                }
                if series.points.len() > MAX_TIMESERIES_POINTS {
                    return Err("too many series points".into());
                }
                let mut prev = None;
                for p in &series.points {
                    if !p.v.is_finite() {
                        return Err("non-finite sample value".into());
                    }
                    if prev.is_some_and(|q: u64| p.t_ms <= q) {
                        return Err("series points not strictly ascending".into());
                    }
                    prev = Some(p.t_ms);
                }
            }
        }
        PanelWidget::Table(t) => {
            if t.columns.len() > MAX_TABLE_COLUMNS || t.rows.len() > MAX_TABLE_ROWS {
                return Err("table dimensions over cap".into());
            }
            let mut col_ids = HashSet::new();
            for c in &t.columns {
                if !col_ids.insert(c.id.clone()) || c.id.len() > 32 || c.label.len() > 64 {
                    return Err("table column invalid".into());
                }
                if c.width_hint.is_some_and(|w| !(4..=48).contains(&w)) {
                    return Err("table width_hint out of range".into());
                }
            }
            if !col_ids.contains(&t.row_key) {
                return Err("table row_key missing".into());
            }
            for row in &t.rows {
                if row.cells.len() != t.columns.len() {
                    return Err("table row cell count mismatch".into());
                }
                for cell in &row.cells {
                    match cell {
                        CellValue::Text { text } if text.len() > MAX_TABLE_CELL_BYTES => {
                            return Err("table cell too long".into());
                        }
                        CellValue::Number { value } if !value.is_finite() => {
                            return Err("table cell non-finite".into());
                        }
                        CellValue::Link { link } => valid_link(link, external_hosts)?,
                        _ => {}
                    }
                }
            }
        }
        PanelWidget::InventoryGrid(g) => validate_inventory_grid(g)?,
        PanelWidget::ChunkHeatmap(h) => validate_heatmap(h)?,
        PanelWidget::TimelineDiff(t) => {
            if t.entries.len() > MAX_TIMELINE_ENTRIES {
                return Err("timeline entries over cap".into());
            }
            if t.source_status.len() > 32 {
                return Err("timeline source_status over cap".into());
            }
            for e in &t.entries {
                if e.id.len() > 64 || e.summary.len() > 256 || e.diff.len() > MAX_DIFF_OPS {
                    return Err("timeline entry over cap".into());
                }
                if e.evidence.len() > MAX_EVIDENCE_REFS_PER_WIDGET {
                    return Err("timeline entry evidence over cap".into());
                }
                for ev in &e.evidence {
                    valid_evidence(ev)?;
                }
                for op in &e.diff {
                    if op.path.len() > 256
                        || op.before.as_deref().is_some_and(|s| s.len() > 1024)
                        || op.after.as_deref().is_some_and(|s| s.len() > 1024)
                    {
                        return Err("diff op over cap".into());
                    }
                }
            }
        }
        PanelWidget::KeyValue(kv) => {
            if kv.entries.len() > MAX_KEYVALUE_ENTRIES {
                return Err("keyvalue entries over cap".into());
            }
            let mut keys = HashSet::new();
            for e in &kv.entries {
                if !keys.insert(e.key.clone()) || e.key.len() > 64 || e.label.len() > 64 {
                    return Err("keyvalue entry invalid".into());
                }
                if let Some(l) = &e.link {
                    valid_link(l, external_hosts)?;
                }
                if let DisplayValue::Text { text } = &e.value
                    && text.len() > 1024
                {
                    return Err("keyvalue text over cap".into());
                }
            }
        }
        PanelWidget::LogFeed(lf) => {
            if lf.lines.len() > MAX_LOGFEED_LINES {
                return Err("logfeed lines over cap".into());
            }
            if lf
                .redaction_notice
                .as_deref()
                .is_some_and(|s| s.len() > 256)
            {
                return Err("logfeed redaction notice too long".into());
            }
            for line in &lf.lines {
                if line.source.len() > 64 || line.message.len() > 2048 {
                    return Err("log line over cap".into());
                }
            }
        }
    }
    Ok(())
}

pub fn validate_inventory_grid(g: &InventoryGrid) -> Result<(), String> {
    if g.capacity == 0 || g.capacity as usize > MAX_INVENTORY_SLOTS {
        return Err("inventory capacity out of range".into());
    }
    if g.slots.len() != g.capacity as usize {
        return Err("inventory slots len != capacity".into());
    }
    for (i, slot) in g.slots.iter().enumerate() {
        if slot.index as usize != i {
            return Err("inventory slot index mismatch".into());
        }
        if let Some(item) = &slot.item {
            if item.item_id.len() > 128 || item.count == 0 || item.count > 255 {
                return Err("inventory item invalid".into());
            }
            if item.lore_preview.len() > 8 || item.lore_preview.iter().any(|l| l.len() > 128) {
                return Err("inventory lore over cap".into());
            }
            if item.nbt.bytes as usize > 8192
                || !hex64(&item.nbt.sha256)
                || item.nbt.preview.len() > 2048
            {
                return Err("inventory nbt over cap".into());
            }
            if item.display_name.as_deref().is_some_and(|s| s.len() > 128) {
                return Err("inventory display_name too long".into());
            }
        }
    }
    if let ContainerRef::ModdedCustom { capacity, .. } = &g.container
        && *capacity != g.capacity
    {
        return Err("container capacity mismatch".into());
    }
    Ok(())
}

pub fn validate_heatmap(h: &ChunkHeatmap) -> Result<(), String> {
    if h.radius_chunks == 0 || h.radius_chunks > 31 {
        return Err("heatmap radius out of range".into());
    }
    if h.cells.len() > MAX_CHUNK_HEATMAP_CELLS {
        return Err("heatmap cells over cap".into());
    }
    let radius = h.radius_chunks as i32;
    let mut seen = HashSet::new();
    for c in &h.cells {
        if !c.value.is_finite() || c.value < 0.0 {
            return Err("heatmap cell value invalid".into());
        }
        if (c.x - h.center.x).abs() > radius || (c.z - h.center.z).abs() > radius {
            return Err("heatmap cell out of radius".into());
        }
        if !seen.insert((c.x, c.z)) {
            return Err("duplicate heatmap cell coords".into());
        }
    }
    Ok(())
}

pub fn validate_descriptor(d: &PanelDescriptor, external_hosts: &[String]) -> Result<(), String> {
    if d.schema_version != PANEL_WIRE_VERSION {
        return Err("unsupported_schema".into());
    }
    if !valid_id(&d.panel_id, 64) || !valid_id(&d.plugin_id, 64) {
        return Err("panel/plugin id invalid".into());
    }
    if d.title.len() > MAX_PANEL_TITLE_BYTES {
        return Err("panel title too long".into());
    }
    if d.description
        .as_deref()
        .is_some_and(|s| s.len() > MAX_PANEL_DESCRIPTION_BYTES)
    {
        return Err("panel description too long".into());
    }
    if d.widgets.len() > MAX_WIDGETS_PER_PANEL {
        return Err("too many widgets".into());
    }
    if d.actions.len() > MAX_ACTIONS_PER_PANEL {
        return Err("too many actions".into());
    }
    if d.links.len() > MAX_LINKS_PER_PANEL {
        return Err("too many links".into());
    }
    let mut widget_ids = HashSet::new();
    for w in &d.widgets {
        let common = match w {
            PanelWidget::StatCard(x) => &x.common,
            PanelWidget::Gauge(x) => &x.common,
            PanelWidget::TimeSeries(x) => &x.common,
            PanelWidget::Table(x) => &x.common,
            PanelWidget::InventoryGrid(x) => &x.common,
            PanelWidget::ChunkHeatmap(x) => &x.common,
            PanelWidget::TimelineDiff(x) => &x.common,
            PanelWidget::KeyValue(x) => &x.common,
            PanelWidget::LogFeed(x) => &x.common,
        };
        valid_common(common, &mut widget_ids)?;
        valid_widget(w, external_hosts)?;
    }
    let mut link_ids = HashSet::new();
    for link in &d.links {
        if !link_ids.insert(link.link_id.clone()) {
            return Err("duplicate link id".into());
        }
        valid_link(link, external_hosts)?;
    }
    for action in &d.actions {
        if !valid_id(&action.action_id, 48) || action.label.len() > 64 {
            return Err("action invalid".into());
        }
        if action.input.fields.len() > 8 {
            return Err("action input fields over cap".into());
        }
        for f in &action.input.fields {
            if f.name.is_empty() || f.name.len() > 32 || f.label.len() > 64 {
                return Err("action field invalid".into());
            }
            if f.max_bytes.is_some_and(|b| b > 8192) || f.enum_values.len() > 32 {
                return Err("action field over cap".into());
            }
        }
    }
    Ok(())
}

pub fn widget_common(w: &PanelWidget) -> &WidgetCommon {
    match w {
        PanelWidget::StatCard(x) => &x.common,
        PanelWidget::Gauge(x) => &x.common,
        PanelWidget::TimeSeries(x) => &x.common,
        PanelWidget::Table(x) => &x.common,
        PanelWidget::InventoryGrid(x) => &x.common,
        PanelWidget::ChunkHeatmap(x) => &x.common,
        PanelWidget::TimelineDiff(x) => &x.common,
        PanelWidget::KeyValue(x) => &x.common,
        PanelWidget::LogFeed(x) => &x.common,
    }
}

// ─── E1b action request/response wire contract ──────────────────────────────
pub const MAX_SLOT_EDITS_PER_ACTION: usize = 16;
pub const MAX_NBT_BYTES_PER_STACK: usize = 8192;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub schema_version: u16,
    pub panel_id: PanelId,
    pub action_id: String,
    pub kind: ActionKind,
    pub target: ActionTarget,
    pub expected_revision: Revision,
    pub idempotency_key: String,
    pub input: ActionInput,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub step_up_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionInput {
    InventorySlotEdit {
        container: ContainerRef,
        edits: Vec<SlotEdit>,
    },
    ServerLifecycle {
        server_id: String,
        op: LifecycleOp,
        countdown_secs: u16,
    },
    ConsoleCommand {
        server_id: String,
        command: String,
    },
    Moderation {
        player_id: PlayerId,
        op: ModerationOp,
        duration_secs: Option<u32>,
    },
    AnnouncementSend {
        scope: AnnouncementScope,
        message: String,
    },
    FileWrite {
        path: String,
        content_b64: String,
    },
    FileDelete {
        path: String,
    },
    FileRename {
        path: String,
        new_path: String,
    },
    BackupCreate {
        server_id: String,
        label: Option<String>,
    },
    #[serde(rename = "backup_restore", alias = "backup_rollback")]
    BackupRestore {
        server_id: String,
        backup_id: String,
        confirm_sha256: String,
        #[serde(default)]
        preview_id: Option<String>,
        #[serde(default)]
        preview_sha256: Option<String>,
    },
    BackupDelete {
        server_id: String,
        backup_id: String,
    },
    BackupPin {
        server_id: String,
        backup_id: String,
    },
    BackupUnpin {
        server_id: String,
        backup_id: String,
    },
    CronUpsert {
        job_id: Option<String>,
        name: String,
        schedule: String,
        action: CronActionKind,
        enabled: bool,
    },
    CronDelete {
        job_id: String,
    },
    CronRunNow {
        job_id: String,
    },
    RollbackExecute {
        #[serde(alias = "plan_id")]
        preview_id: String,
        preview_sha256: String,
    },
    ConfigApply {
        server_id: String,
        file: String,
        patch: ConfigPatch,
        base_sha256: String,
    },
    ConfigUndo {
        server_id: String,
        file: String,
        snapshot_id: String,
    },
    PermissionTreeApply {
        server_id: String,
        tree: PermissionTreePatch,
        base_sha256: String,
    },
    PermissionTreeUndo {
        server_id: String,
        snapshot_id: String,
    },
    ProxyBackendAdd {
        proxy_id: String,
        backend_id: String,
        address: String,
        #[serde(default)]
        server_id: Option<String>,
        #[serde(default)]
        weight: Option<u32>,
    },
    ProxyBackendDrain {
        proxy_id: String,
        backend_id: String,
        #[serde(default, alias = "transfer_countdown_secs")]
        countdown_secs: u16,
    },
    ProxyBackendUndrain {
        proxy_id: String,
        backend_id: String,
    },
    ProxyBackendRemove {
        proxy_id: String,
        backend_id: String,
    },
    ProxyTransferPlayer {
        proxy_id: String,
        player_id: PlayerId,
        to_backend: String,
        #[serde(default)]
        from_backend: Option<String>,
    },
    ProxyMaintenanceSet {
        proxy_id: String,
        enabled: bool,
        #[serde(default)]
        message: String,
    },
    ProxyMotdSet {
        proxy_id: String,
        motd: String,
    },
    ProxyForcedHostsSet {
        proxy_id: String,
        forced_hosts: Vec<ForcedHostSpec>,
    },
    ProxyCapSet {
        proxy_id: String,
        max_players: u16,
    },
    RollingRestartStart {
        group_id: String,
        #[serde(default, alias = "backends")]
        server_ids: Vec<String>,
        #[serde(default)]
        drain_countdown_secs: u16,
        #[serde(default)]
        health_timeout_secs: Option<u16>,
    },
    RollingRestartPause {
        run_id: String,
    },
    RollingRestartAbort {
        run_id: String,
    },
    RollingRestartResume {
        run_id: String,
    },
    ReportClaim {
        report_id: String,
    },
    ReportClose {
        report_id: String,
        disposition: ReportDisposition,
    },
    ReportEscalate {
        report_id: String,
        #[serde(default)]
        note: Option<String>,
    },
    ReportComment {
        report_id: String,
        comment: String,
    },
    AnticheatDecision {
        item_id: String,
        decision: AnticheatVerdict,
        #[serde(default)]
        evidence_ids: Vec<String>,
        #[serde(default)]
        note: Option<String>,
    },
    EconomyCaseCreate {
        subject_player_id: String,
        #[serde(default)]
        evidence_ids: Vec<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        anomaly_ids: Vec<String>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        linked_report_ids: Vec<String>,
    },
    EconomyCaseUpdate {
        case_id: String,
        #[serde(default)]
        status: Option<EconomyCaseStatus>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        conclusion: Option<String>,
        #[serde(default)]
        evidence_ids: Vec<String>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        linked_report_ids: Vec<String>,
    },
    PlayerIpUnmask {
        server_id: String,
        player_id: String,
    },
    AppealDecide {
        appeal_id: String,
        decision: AppealDecision,
    },
    #[serde(rename = "liveops_schedule", alias = "live_ops_schedule")]
    LiveOpsSchedule {
        server_id: String,
        at_ms: u64,
        action: LiveOpsAction,
        #[serde(default)]
        timezone: Option<String>,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        schedule_id: Option<String>,
    },
    #[serde(rename = "liveops_cancel", alias = "live_ops_cancel")]
    LiveOpsCancel {
        schedule_id: String,
    },
    StaffHandoverWrite {
        note: String,
        #[serde(default)]
        unresolved_items: Vec<String>,
    },
    ModInstallCatalog {
        server_id: String,
        mod_id: String,
        sha256: String,
        #[serde(default)]
        content_b64: Option<String>,
    },
    ModUploadInstall {
        server_id: String,
        filename: String,
        content_b64: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    ModEnable {
        server_id: String,
        mod_id: String,
    },
    ModDisable {
        server_id: String,
        mod_id: String,
    },
    ModUpdate {
        server_id: String,
        mod_id: String,
        sha256: String,
        #[serde(default)]
        content_b64: Option<String>,
    },
    ModRemove {
        server_id: String,
        mod_id: String,
    },
    ModRollback {
        server_id: String,
        snapshot_id: String,
    },
    ModFleetRollout {
        mod_id: String,
        sha256: String,
        targets: Vec<String>,
        #[serde(default)]
        content_b64: Option<String>,
    },
    DatapackInstall {
        server_id: String,
        world_id: String,
        filename: String,
        content_b64: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    DatapackEnable {
        server_id: String,
        world_id: String,
        pack_id: String,
    },
    DatapackDisable {
        server_id: String,
        world_id: String,
        pack_id: String,
    },
    DatapackReorder {
        server_id: String,
        world_id: String,
        order: Vec<String>,
    },
    DatapackRemove {
        server_id: String,
        world_id: String,
        pack_id: String,
    },
    DatapackRollback {
        server_id: String,
        world_id: String,
        snapshot_id: String,
    },
    DatapackReload {
        server_id: String,
        world_id: String,
    },
    ResourcePackUpload {
        server_id: String,
        filename: String,
        content_b64: String,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        base_sha256: Option<String>,
    },
    ResourcePackActivate {
        server_id: String,
        #[serde(alias = "pack_id")]
        version_id: String,
        #[serde(default)]
        prompt: Option<String>,
        #[serde(default)]
        require_resource_pack: Option<bool>,
        #[serde(default)]
        base_sha256: Option<String>,
    },
    ResourcePackExternalUrlSet {
        server_id: String,
        url: String,
        #[serde(default)]
        sha1: Option<String>,
        #[serde(default)]
        prompt: Option<String>,
        #[serde(default)]
        require_resource_pack: Option<bool>,
        #[serde(default)]
        base_sha256: Option<String>,
    },
    ResourcePackRemove {
        server_id: String,
        #[serde(alias = "pack_id")]
        version_id: String,
        #[serde(default)]
        base_sha256: Option<String>,
    },
    ResourcePackRollback {
        server_id: String,
        snapshot_id: String,
        #[serde(default)]
        base_sha256: Option<String>,
    },
    ServerPropertiesApply {
        server_id: String,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        updates: BTreeMap<String, Option<String>>,
        #[serde(default)]
        base_sha256: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForcedHostSpec {
    pub host: String,
    pub backend_id: String,
}

impl ActionInput {
    pub fn kind(&self) -> ActionKind {
        match self {
            Self::InventorySlotEdit { .. } => ActionKind::InventorySlotEdit,
            Self::ServerLifecycle { .. } => ActionKind::ServerLifecycle,
            Self::ConsoleCommand { .. } => ActionKind::ConsoleCommand,
            Self::Moderation { op, .. } => match op {
                ModerationOp::Warn => ActionKind::ModerationWarn,
                ModerationOp::Kick => ActionKind::ModerationKick,
                ModerationOp::Mute => ActionKind::ModerationMute,
                ModerationOp::Tempban => ActionKind::ModerationTempban,
                ModerationOp::Ban => ActionKind::ModerationBan,
                ModerationOp::Unban => ActionKind::ModerationUnban,
            },
            Self::AnnouncementSend { .. } => ActionKind::AnnouncementSend,
            Self::FileWrite { .. } => ActionKind::FileWrite,
            Self::FileDelete { .. } => ActionKind::FileDelete,
            Self::FileRename { .. } => ActionKind::FileRename,
            Self::BackupCreate { .. } => ActionKind::BackupCreate,
            Self::BackupRestore { .. } => ActionKind::BackupRestore,
            Self::BackupDelete { .. } => ActionKind::BackupDelete,
            Self::BackupPin { .. } => ActionKind::BackupPin,
            Self::BackupUnpin { .. } => ActionKind::BackupUnpin,
            Self::CronUpsert { .. } => ActionKind::CronUpsert,
            Self::CronDelete { .. } => ActionKind::CronDelete,
            Self::CronRunNow { .. } => ActionKind::CronRunNow,
            Self::RollbackExecute { .. } => ActionKind::RollbackExecute,
            Self::ConfigApply { .. } => ActionKind::ConfigApply,
            Self::ConfigUndo { .. } => ActionKind::ConfigUndo,
            Self::PermissionTreeApply { .. } => ActionKind::PermissionTreeApply,
            Self::PermissionTreeUndo { .. } => ActionKind::PermissionTreeUndo,
            Self::ProxyBackendAdd { .. } => ActionKind::ProxyBackendAdd,
            Self::ProxyBackendDrain { .. } => ActionKind::ProxyBackendDrain,
            Self::ProxyBackendUndrain { .. } => ActionKind::ProxyBackendUndrain,
            Self::ProxyBackendRemove { .. } => ActionKind::ProxyBackendRemove,
            Self::ProxyTransferPlayer { .. } => ActionKind::ProxyTransferPlayer,
            Self::ProxyMaintenanceSet { .. } => ActionKind::ProxyMaintenanceSet,
            Self::ProxyMotdSet { .. } => ActionKind::ProxyMotdSet,
            Self::ProxyForcedHostsSet { .. } => ActionKind::ProxyForcedHostsSet,
            Self::ProxyCapSet { .. } => ActionKind::ProxyCapSet,
            Self::RollingRestartStart { .. } => ActionKind::RollingRestartStart,
            Self::RollingRestartPause { .. } => ActionKind::RollingRestartPause,
            Self::RollingRestartAbort { .. } => ActionKind::RollingRestartAbort,
            Self::RollingRestartResume { .. } => ActionKind::RollingRestartResume,
            Self::ReportClaim { .. } => ActionKind::ReportClaim,
            Self::ReportClose { .. } => ActionKind::ReportClose,
            Self::ReportEscalate { .. } => ActionKind::ReportEscalate,
            Self::ReportComment { .. } => ActionKind::ReportComment,
            Self::AnticheatDecision { .. } => ActionKind::AnticheatDecision,
            Self::EconomyCaseCreate { .. } => ActionKind::EconomyCaseCreate,
            Self::EconomyCaseUpdate { .. } => ActionKind::EconomyCaseUpdate,
            Self::PlayerIpUnmask { .. } => ActionKind::PlayerIpUnmask,
            Self::AppealDecide { .. } => ActionKind::AppealDecide,
            Self::LiveOpsSchedule { .. } => ActionKind::LiveOpsSchedule,
            Self::LiveOpsCancel { .. } => ActionKind::LiveOpsCancel,
            Self::StaffHandoverWrite { .. } => ActionKind::StaffHandoverWrite,
            Self::ModInstallCatalog { .. } => ActionKind::ModInstallCatalog,
            Self::ModUploadInstall { .. } => ActionKind::ModUploadInstall,
            Self::ModEnable { .. } => ActionKind::ModEnable,
            Self::ModDisable { .. } => ActionKind::ModDisable,
            Self::ModUpdate { .. } => ActionKind::ModUpdate,
            Self::ModRemove { .. } => ActionKind::ModRemove,
            Self::ModRollback { .. } => ActionKind::ModRollback,
            Self::ModFleetRollout { .. } => ActionKind::ModFleetRollout,
            Self::DatapackInstall { .. } => ActionKind::DatapackInstall,
            Self::DatapackEnable { .. } => ActionKind::DatapackEnable,
            Self::DatapackDisable { .. } => ActionKind::DatapackDisable,
            Self::DatapackReorder { .. } => ActionKind::DatapackReorder,
            Self::DatapackRemove { .. } => ActionKind::DatapackRemove,
            Self::DatapackRollback { .. } => ActionKind::DatapackRollback,
            Self::DatapackReload { .. } => ActionKind::DatapackReload,
            Self::ResourcePackUpload { .. } => ActionKind::ResourcePackUpload,
            Self::ResourcePackActivate { .. } => ActionKind::ResourcePackActivate,
            Self::ResourcePackExternalUrlSet { .. } => ActionKind::ResourcePackExternalUrlSet,
            Self::ResourcePackRemove { .. } => ActionKind::ResourcePackRemove,
            Self::ResourcePackRollback { .. } => ActionKind::ResourcePackRollback,
            Self::ServerPropertiesApply { .. } => ActionKind::ServerPropertiesApply,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportDisposition {
    Actioned,
    NoAction,
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnticheatVerdict {
    #[serde(rename = "confirmed", alias = "confirm")]
    Confirmed,
    #[serde(rename = "false_positive", alias = "dismiss")]
    FalsePositive,
    #[serde(rename = "inconclusive", alias = "escalate")]
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EconomyCaseStatus {
    Open,
    Investigating,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppealDecision {
    Uphold,
    Reduce,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveOpsAction {
    Announcement,
    Maintenance,
    TypedScheduledEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleOp {
    Start,
    GracefulStop,
    Restart,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationOp {
    Warn,
    Mute,
    Kick,
    Tempban,
    Ban,
    Unban,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnnouncementScope {
    Network,
    Server { server_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronActionKind {
    BackupCreate,
    AnnouncementSend,
    ServerRestart,
    ServerGracefulStop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotEdit {
    pub index: u16,
    pub expected: SlotExpectation,
    pub new_item: Option<NewItemStack>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlotExpectation {
    Empty,
    Item {
        item_id: String,
        count: u16,
        nbt_sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewItemStack {
    pub item_id: String,
    pub count: u16,
    #[serde(default)]
    pub nbt_snbt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelActionResult {
    pub schema_version: u16,
    pub ok: bool,
    pub action_id: String,
    pub request_id: String,
    pub idempotency_key: String,
    pub outcome: ActionOutcome,
    pub new_revision: Option<Revision>,
    pub audit_event_id: String,
    pub refresh: RefreshHint,
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Applied,
    AlreadyApplied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshHint {
    pub panel: bool,
    pub widget_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    Forbidden,
    StepUpRequired,
    ReasonRequired,
    StaleRevision,
    SlotMismatch,
    CapExceeded,
    InvalidInput,
    RateLimited,
    NotFound,
    Conflict,
    UnsupportedSchema,
    NodeUnreachable,
    StalePolicy,
    PluginFault,
    ReadOnlyMode,
    Timeout,
    PayloadTooLarge,
    CsrfFailed,
    OriginRejected,
    AuditUnavailable,
    IdempotencyConflict,
    Internal,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::StepUpRequired => "step_up_required",
            Self::ReasonRequired => "reason_required",
            Self::StaleRevision => "stale_revision",
            Self::SlotMismatch => "slot_mismatch",
            Self::CapExceeded => "cap_exceeded",
            Self::InvalidInput => "invalid_input",
            Self::RateLimited => "rate_limited",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::NodeUnreachable => "node_unreachable",
            Self::StalePolicy => "stale_policy",
            Self::PluginFault => "plugin_fault",
            Self::ReadOnlyMode => "read_only_mode",
            Self::Timeout => "timeout",
            Self::PayloadTooLarge => "payload_too_large",
            Self::CsrfFailed => "csrf_failed",
            Self::OriginRejected => "origin_rejected",
            Self::AuditUnavailable => "audit_unavailable",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::Internal => "internal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    pub schema_version: u16,
    pub code: ErrorCode,
    pub message: String,
    pub retry_after_ms: Option<u64>,
    pub current_revision: Option<Revision>,
    pub details: Option<serde_json::Value>,
}
