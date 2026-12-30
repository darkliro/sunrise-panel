//! Bounded, fail-closed plugin snapshot ingestion for the 24 snapshot-capable plugins.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value};

pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
pub const MAX_DEPTH: usize = 8;
pub const MAX_STRING_LEN: usize = 512;
pub const MAX_ARRAY_LEN: usize = 128;
pub const MAX_OBJECT_KEYS: usize = 128;
pub const SUPPORTED_SCHEMA_VERSION: u16 = 1;

const FORBIDDEN_KEY_PARTS: [&str; 6] = [
    "token", "secret", "webhook", "password", "api_key", "api-key",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl SnapshotError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "invalid_snapshot",
            message: message.into(),
        }
    }

    fn too_large(message: impl Into<String>) -> Self {
        Self {
            status: 413,
            code: "payload_too_large",
            message: message.into(),
        }
    }
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SnapshotError {}

struct BoundedSeed {
    depth: usize,
}

struct BoundedVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for BoundedVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        if v.len() > MAX_STRING_LEN {
            return Err(E::custom("string exceeds max length"));
        }
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        if v.len() > MAX_STRING_LEN {
            return Err(E::custom("string exceeds max length"));
        }
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        BoundedSeed { depth: self.depth }.deserialize(d)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_DEPTH {
            return Err(de::Error::custom("max nesting depth exceeded"));
        }
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(BoundedSeed {
            depth: self.depth + 1,
        })? {
            if out.len() >= MAX_ARRAY_LEN {
                return Err(de::Error::custom("array exceeds max length"));
            }
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_DEPTH {
            return Err(de::Error::custom("max nesting depth exceeded"));
        }
        let mut out = serde_json::Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key_seed(BoundedSeed {
            depth: self.depth + 1,
        })? {
            let key = match key {
                Value::String(k) => k,
                _ => return Err(de::Error::custom("object keys must be strings")),
            };
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate object key rejected"));
            }
            if seen.len() > MAX_OBJECT_KEYS {
                return Err(de::Error::custom("object exceeds max keys"));
            }
            if key.len() > MAX_STRING_LEN {
                return Err(de::Error::custom("object key too long"));
            }
            let value = map.next_value_seed(BoundedSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

impl<'de> DeserializeSeed<'de> for BoundedSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(BoundedVisitor { depth: self.depth })
    }
}

fn looks_secret(key: &str, value: &Value) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with("_configured") && value.is_boolean() {
        return false;
    }
    FORBIDDEN_KEY_PARTS.iter().any(|part| lower.contains(part))
}

fn reject_secret_keys(value: &Value, path: &str) -> Result<(), SnapshotError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if looks_secret(key, child) {
                    return Err(SnapshotError::invalid(format!(
                        "secret-like key rejected at {}",
                        if path.is_empty() { key.as_str() } else { path }
                    )));
                }
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                reject_secret_keys(child, &child_path)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                reject_secret_keys(item, path)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn validate_raw(raw: &str) -> Result<Value, SnapshotError> {
    if raw.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::too_large(
            "snapshot exceeds the 64 KiB payload cap",
        ));
    }
    if raw.trim().is_empty() {
        return Err(SnapshotError::invalid("snapshot body is empty"));
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = BoundedSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| SnapshotError::invalid(format!("malformed snapshot JSON: {e}")))?;
    de.end()
        .map_err(|e| SnapshotError::invalid(format!("trailing JSON rejected: {e}")))?;
    reject_secret_keys(&value, "")?;
    let Some(obj) = value.as_object() else {
        return Err(SnapshotError::invalid("snapshot must be a JSON object"));
    };
    if let Some(version) = obj.get("schema_version") {
        let Some(v) = version.as_u64() else {
            return Err(SnapshotError::invalid(
                "schema_version must be an unsigned integer",
            ));
        };
        if v != u64::from(SUPPORTED_SCHEMA_VERSION) {
            return Err(SnapshotError::invalid(format!(
                "unsupported snapshot schema_version {v}"
            )));
        }
    }
    Ok(value)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSnapshot {
    pub plugin: String,
    pub schema_version: u16,
    pub payload: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscordSnapshot {
    plugin: String,
    bridge_configured: bool,
    token_configured: bool,
    webhook_configured: bool,
    bridge_enabled: bool,
    join_alerts: bool,
    leave_alerts: bool,
    death_alerts: bool,
    advancement_alerts: bool,
    staff_console_enabled: bool,
    game_relays: u64,
    discord_relays: u64,
    alerts: u64,
    staff_commands: u64,
    pending_link_codes: usize,
    linked_accounts: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClansSnapshot {
    plugin: String,
    clans: usize,
    players_in_clans: usize,
    total_bank: u64,
    alliances: usize,
    rivalries: usize,
    chat_messages: u64,
    total_deposits: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FriendsSnapshot {
    plugin: String,
    players_with_friends: usize,
    friendships: usize,
    pending_requests: usize,
    online_players: usize,
    requests_sent: u64,
    requests_accepted: u64,
    teleports: u64,
    tp_cooldown_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MailSnapshot {
    plugin: String,
    mailboxes: usize,
    total_mail: usize,
    unread_mail: usize,
    mail_sent: u64,
    mail_read: u64,
    mail_cleared: u64,
    announcements: usize,
    announcements_sent: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VotingSnapshot {
    plugin: String,
    total_votes: u64,
    rejected_votes: u64,
    unique_voters: usize,
    reward_grants: u64,
    rewards_configured: usize,
    party_goal: u64,
    party_progress: u64,
    parties_triggered: u64,
    secret_configured: bool,
    max_body_bytes: usize,
    max_skew_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SkillsSnapshot {
    plugin: String,
    players: usize,
    total_xp: u64,
    total_grants: u64,
    level_ups: u64,
    highest_level: u32,
    per_skill_xp: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JobsSnapshot {
    plugin: String,
    workers: usize,
    employed: usize,
    total_actions: u64,
    total_payout: u64,
    rate_limit_hits: u64,
    top_level: u32,
    max_actions: usize,
    window_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CratesSnapshot {
    plugin: String,
    crates: usize,
    crate_ids: Vec<String>,
    total_opens: u64,
    physical_keys_issued: u64,
    virtual_keys_issued: u64,
    broadcasts_sent: u64,
    history_count: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QuestsSnapshot {
    plugin: String,
    quests: usize,
    daily_quests: usize,
    weekly_quests: usize,
    players: usize,
    events_recorded: u64,
    completions: u64,
    claims: u64,
    coins_awarded: u64,
    xp_awarded: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChestShopSnapshot {
    plugin: String,
    shops: usize,
    total_stock: u64,
    total_transactions: u64,
    units_transacted: u64,
    total_gross: u64,
    total_tax: u64,
    tax_percent: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RtpSnapshot {
    plugin: String,
    min_radius: u32,
    max_radius: u32,
    border_radius: u32,
    cooldown_ms: u64,
    cost: u64,
    max_attempts: u32,
    allowed_worlds: usize,
    blocked_biomes: usize,
    total_teleports: u64,
    total_spent: u64,
    cooldown_rejections: u64,
    no_safe_location: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GravesSnapshot {
    plugin: String,
    active_graves: usize,
    stored_items: u64,
    total_created: u64,
    total_recovered: u64,
    total_expired: u64,
    ttl_ms: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackpacksSnapshot {
    plugin: String,
    backpacks: usize,
    total_slots: usize,
    used_slots: usize,
    stored_items: u64,
    tiers: usize,
    permission_bindings: usize,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SleepSnapshot {
    plugin: String,
    percentage: u8,
    afk_excluded: bool,
    allowed_worlds: Vec<String>,
    worlds_tracked: usize,
    sleeping_now: usize,
    worlds_skipped: usize,
    total_skips: u64,
    total_broadcasts: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HologramsSnapshot {
    plugin: String,
    holograms: usize,
    visible: usize,
    total_lines: usize,
    total_pages: usize,
    placeholder_lines: usize,
    host_handles: usize,
    total_created: u64,
    total_removed: u64,
    total_page_turns: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NpcsSnapshot {
    plugin: String,
    npcs: usize,
    visible: usize,
    with_skin: usize,
    dialogue_lines: usize,
    commands: usize,
    interactions: u64,
    host_handles: usize,
    total_created: u64,
    total_removed: u64,
    revision: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TicketsSnapshot {
    plugin: String,
    total_tickets: usize,
    open_tickets: usize,
    claimed_tickets: usize,
    closed_tickets: usize,
    urgent_tickets: usize,
    high_tickets: usize,
    normal_tickets: usize,
    low_tickets: usize,
    total_comments: u64,
    reopened_tickets: usize,
    #[serde(default)]
    tickets: Vec<TicketEntrySnapshot>,
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TicketEntrySnapshot {
    #[serde(default)]
    id: String,
    #[serde(default)]
    player_id: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    priority: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    assigned_to: String,
    #[serde(default)]
    comments: usize,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WebmapSnapshot {
    plugin: String,
    worlds: usize,
    tiles: usize,
    dirty_tiles: usize,
    markers: usize,
    players_total: usize,
    players_visible: usize,
    total_tile_marks: u64,
    total_dirty_flushes: u64,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    tile_details: Vec<WebmapTileSnapshot>,
    #[serde(default)]
    marker_details: Vec<WebmapMarkerSnapshot>,
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WebmapTileSnapshot {
    #[serde(default)]
    world: String,
    #[serde(default)]
    x: i32,
    #[serde(default)]
    z: i32,
    #[serde(default)]
    url: String,
    #[serde(default)]
    dirty: bool,
    #[serde(default)]
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WebmapMarkerSnapshot {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    world: String,
    #[serde(default)]
    x: f64,
    #[serde(default)]
    y: f64,
    #[serde(default)]
    z: f64,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    visible: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AnticheatSnapshot {
    plugin: String,
    monitored_players: usize,
    total_violations: u64,
    movement_violations: u64,
    combat_violations: u64,
    total_decays: u64,
    warnings_issued: u64,
    kicks_issued: u64,
    bans_issued: u64,
    alerts_enabled: bool,
    pending_alerts: usize,
    #[serde(default)]
    alerts: Vec<AnticheatAlertSnapshot>,
    #[serde(default)]
    profiles: Vec<AnticheatProfileSnapshot>,
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AnticheatAlertSnapshot {
    #[serde(default)]
    alert_id: String,
    #[serde(default)]
    player_id: String,
    #[serde(default)]
    check: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    violations: u32,
    #[serde(default)]
    created_at_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AnticheatProfileSnapshot {
    #[serde(default)]
    player_id: String,
    #[serde(default)]
    violations: u64,
    #[serde(default)]
    vl: f64,
    #[serde(default)]
    movements: u64,
    #[serde(default)]
    combats: u64,
    #[serde(default)]
    last_violation_at_ms: u64,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustomItemsSnapshot {
    plugin: String,
    items: usize,
    blocks: usize,
    recipes: usize,
    pack_files: usize,
    pack_digest: String,
    total_reloads: u64,
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackupEntrySnapshot {
    #[serde(default)]
    backup_id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    status: String,
    #[serde(default)]
    manifest_sha256: String,
    #[serde(default)]
    restored_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackupsSnapshot {
    plugin: String,
    #[serde(default)]
    total_backups: usize,
    #[serde(default)]
    pinned_backups: usize,
    #[serde(default)]
    available_backups: usize,
    #[serde(default)]
    restored_backups: usize,
    #[serde(default)]
    failed_backups: usize,
    #[serde(default)]
    total_size_bytes: u64,
    #[serde(default)]
    last_backup_at_ms: u64,
    #[serde(default)]
    backups: Vec<BackupEntrySnapshot>,
    #[serde(default)]
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ModerationEntrySnapshot {
    #[serde(default)]
    id: String,
    #[serde(default)]
    player_id: String,
    #[serde(default)]
    op: String,
    #[serde(default)]
    duration_secs: Option<u32>,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    actor_id: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ModerationSnapshot {
    plugin: String,
    #[serde(default)]
    active_bans: usize,
    #[serde(default)]
    active_mutes: usize,
    #[serde(default)]
    total_bans: u64,
    #[serde(default)]
    total_tempbans: u64,
    #[serde(default)]
    total_mutes: u64,
    #[serde(default)]
    total_warns: u64,
    #[serde(default)]
    total_kicks: u64,
    #[serde(default)]
    bans: Vec<ModerationEntrySnapshot>,
    #[serde(default)]
    mutes: Vec<ModerationEntrySnapshot>,
    #[serde(default)]
    history: Vec<ModerationEntrySnapshot>,
    #[serde(default)]
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchtowerHealthEntry {
    #[serde(default)]
    plugin_id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    ticks_missed: u64,
    #[serde(default)]
    last_check_at_ms: u64,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchtowerEventSnapshot {
    #[serde(default)]
    event_id: String,
    #[serde(default)]
    plugin_id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    ts_ms: u64,
    #[serde(default)]
    acknowledged: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchtowerSnapshot {
    plugin: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    monitored_plugins: usize,
    #[serde(default)]
    healthy_plugins: usize,
    #[serde(default)]
    degraded_plugins: usize,
    #[serde(default)]
    event_count: u64,
    #[serde(default)]
    last_check_at_ms: u64,
    #[serde(default)]
    health: Vec<WatchtowerHealthEntry>,
    #[serde(default)]
    events: Vec<WatchtowerEventSnapshot>,
    #[serde(default)]
    revision: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SparkProviderSnapshot {
    #[serde(default)]
    name: String,
    #[serde(default)]
    samples: u64,
    #[serde(default)]
    share: f64,
    #[serde(default)]
    mspt: f64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SparkSnapshot {
    plugin: String,
    #[serde(default)]
    tps: f64,
    #[serde(default)]
    mspt_avg: f64,
    #[serde(default)]
    mspt_p95: f64,
    #[serde(default)]
    mspt_max: f64,
    #[serde(default)]
    players_online: usize,
    #[serde(default)]
    uptime_ms: u64,
    #[serde(default)]
    profiler_running: bool,
    #[serde(default)]
    profiler_samples: u64,
    #[serde(default)]
    profiler_top: Vec<SparkProviderSnapshot>,
    #[serde(default)]
    revision: u64,
}

fn typed_payload(plugin_id: &str, value: &Value) -> Result<Value, SnapshotError> {
    macro_rules! parse {
        ($ty:ty) => {{
            let parsed: $ty = serde_json::from_value(value.clone())
                .map_err(|e| SnapshotError::invalid(format!("schema validation failed: {e}")))?;
            serde_json::to_value(parsed).map_err(|e| {
                SnapshotError::invalid(format!("snapshot normalization failed: {e}"))
            })?
        }};
    }
    Ok(match plugin_id {
        "sunrise-discord" => parse!(DiscordSnapshot),
        "sunrise-clans" => parse!(ClansSnapshot),
        "sunrise-friends" => parse!(FriendsSnapshot),
        "sunrise-mail" => parse!(MailSnapshot),
        "sunrise-voting" => parse!(VotingSnapshot),
        "sunrise-skills" => parse!(SkillsSnapshot),
        "sunrise-jobs" => parse!(JobsSnapshot),
        "sunrise-crates" => parse!(CratesSnapshot),
        "sunrise-quests" => parse!(QuestsSnapshot),
        "sunrise-chestshop" => parse!(ChestShopSnapshot),
        "sunrise-rtp" => parse!(RtpSnapshot),
        "sunrise-graves" => parse!(GravesSnapshot),
        "sunrise-backpacks" => parse!(BackpacksSnapshot),
        "sunrise-sleep" => parse!(SleepSnapshot),
        "sunrise-holograms" => parse!(HologramsSnapshot),
        "sunrise-npcs" => parse!(NpcsSnapshot),
        "sunrise-tickets" => parse!(TicketsSnapshot),
        "sunrise-webmap" => parse!(WebmapSnapshot),
        "sunrise-anticheat" => parse!(AnticheatSnapshot),
        "sunrise-customitems" => parse!(CustomItemsSnapshot),
        "sunrise-backups" => parse!(BackupsSnapshot),
        "sunrise-moderation" => parse!(ModerationSnapshot),
        "sunrise-watchtower" => parse!(WatchtowerSnapshot),
        "sunrise-spark" => parse!(SparkSnapshot),
        _ => return Err(SnapshotError::invalid("unsupported snapshot plugin")),
    })
}

pub fn parse_plugin_snapshot(plugin_id: &str, raw: &str) -> Result<PluginSnapshot, SnapshotError> {
    if !crate::plugin_catalog::is_snapshot_plugin(plugin_id) {
        return Err(SnapshotError::invalid("unsupported snapshot plugin"));
    }
    let mut value = validate_raw(raw)?;
    let obj = value
        .as_object_mut()
        .ok_or_else(|| SnapshotError::invalid("snapshot must be a JSON object"))?;
    obj.remove("schema_version");
    let declared = obj
        .get("plugin")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if declared != plugin_id {
        return Err(SnapshotError::invalid(
            "snapshot plugin field does not match target plugin",
        ));
    }
    let payload = typed_payload(plugin_id, &value)?;
    Ok(PluginSnapshot {
        plugin: plugin_id.to_string(),
        schema_version: SUPPORTED_SCHEMA_VERSION,
        payload,
    })
}

pub fn validate_stored_snapshot(
    plugin_id: &str,
    raw: &str,
) -> Result<PluginSnapshot, SnapshotError> {
    let stored: PluginSnapshot = serde_json::from_str(raw)
        .map_err(|e| SnapshotError::invalid(format!("stored snapshot malformed: {e}")))?;
    if stored.plugin != plugin_id || stored.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(SnapshotError::invalid("stored snapshot metadata mismatch"));
    }
    let canonical = serde_json::to_string(&stored.payload)
        .map_err(|e| SnapshotError::invalid(format!("stored snapshot encode: {e}")))?;
    validate_raw(&canonical)?;
    let payload = typed_payload(plugin_id, &stored.payload)?;
    Ok(PluginSnapshot {
        plugin: stored.plugin,
        schema_version: stored.schema_version,
        payload,
    })
}

pub fn snapshot_fields(snapshot: &PluginSnapshot) -> Vec<(String, String)> {
    let Some(map) = snapshot.payload.as_object() else {
        return Vec::new();
    };
    map.iter()
        .filter(|(k, _)| k.as_str() != "plugin")
        .map(|(k, v)| {
            let rendered = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Array(items) => items
                    .iter()
                    .map(|item| match item {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::Object(entries) => entries
                    .iter()
                    .map(|(ek, ev)| {
                        format!(
                            "{ek}={}",
                            ev.as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| ev.to_string())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::Null => String::new(),
            };
            (k.clone(), rendered)
        })
        .collect()
}
