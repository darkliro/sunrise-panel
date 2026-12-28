//! E1e investigation & case workflow: reports triage, anti-cheat queue, economy monitor, staff ops.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mutations::{Punishment, action_kind_name};
use crate::rbac::Permission;
use crate::store::{Store, sha256_hex};
pub use crate::wire::{
    AnticheatVerdict, AppealDecision, EconomyCaseStatus, LiveOpsAction, ReportDisposition,
};
use crate::wire::{
    EvidenceKind, EvidenceRef, EvidenceSource, EvidenceSourceStatus, Redaction, SourceState,
    clean_text,
};

pub const REPORT_SLA_FIRST_RESPONSE_MS: u64 = 30 * 60 * 1000;
pub const REPORT_SLA_RESOLUTION_MS: u64 = 4 * 60 * 60 * 1000;
pub const MAX_HANDOVER_NOTE_BYTES: usize = 4096;
pub const MAX_CASE_NOTE_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportState {
    New,
    Claimed,
    Escalated,
    Closed,
}

impl ReportState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Claimed => "claimed",
            Self::Escalated => "escalated",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportPriority {
    Low,
    Normal,
    High,
    Urgent,
}

impl AnticheatVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::FalsePositive => "false_positive",
            Self::Inconclusive => "inconclusive",
        }
    }
}

impl EconomyCaseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Investigating => "investigating",
            Self::Closed => "closed",
        }
    }
}

impl AppealDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uphold => "uphold",
            Self::Reduce => "reduce",
            Self::Revoke => "revoke",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenSource {
    pub state: String,
    pub reason: Option<String>,
    pub captured_at_ms: Option<u64>,
    pub data: Option<Value>,
}

impl FrozenSource {
    pub fn available(data: Value, captured_at_ms: u64) -> Self {
        Self {
            state: "available".into(),
            reason: None,
            captured_at_ms: Some(captured_at_ms),
            data: Some(data),
        }
    }

    pub fn unavailable(reason: &str) -> Self {
        Self {
            state: "unavailable".into(),
            reason: Some(clean_text(reason, 128)),
            captured_at_ms: None,
            data: None,
        }
    }

    pub fn is_available(&self) -> bool {
        self.state == "available"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenContext {
    pub captured_at_ms: u64,
    pub chat: FrozenSource,
    pub inventory: FrozenSource,
    pub location: FrozenSource,
    pub ping_tps: FrozenSource,
    pub combat_log: FrozenSource,
    pub coreprotect: FrozenSource,
}

impl FrozenContext {
    pub fn source_status(&self) -> Vec<EvidenceSourceStatus> {
        let mut out = Vec::new();
        for (name, src) in [
            ("chat", &self.chat),
            ("inventory", &self.inventory),
            ("location", &self.location),
            ("ping_tps", &self.ping_tps),
            ("combat_log", &self.combat_log),
            ("coreprotect", &self.coreprotect),
        ] {
            let state = if src.is_available() {
                SourceState::Available
            } else {
                SourceState::Unavailable {
                    reason: src
                        .reason
                        .clone()
                        .unwrap_or_else(|| "source unavailable at capture time".into()),
                }
            };
            out.push(EvidenceSourceStatus {
                source: EvidenceSource {
                    server_id: None,
                    node_id: None,
                    plugin_id: Some(format!("frozen:{name}")),
                },
                state,
                captured_at_ms: src.captured_at_ms,
            });
        }
        out
    }

    pub fn unavailable_sources(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, src) in [
            ("chat", &self.chat),
            ("inventory", &self.inventory),
            ("location", &self.location),
            ("ping_tps", &self.ping_tps),
            ("combat_log", &self.combat_log),
            ("coreprotect", &self.coreprotect),
        ] {
            if !src.is_available() {
                out.push((
                    name.to_string(),
                    src.reason.clone().unwrap_or_else(|| "unavailable".into()),
                ));
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportComment {
    pub id: String,
    pub actor_id: String,
    pub body: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRecord {
    pub report_id: String,
    pub server_id: String,
    pub source_plugin: String,
    pub reporter_id: String,
    pub reporter_name: String,
    pub subject_player_id: String,
    pub subject_name: String,
    pub category: String,
    pub reason: String,
    pub priority: ReportPriority,
    pub state: ReportState,
    pub assigned_to: Option<String>,
    pub escalated_to: Option<String>,
    pub disposition: Option<ReportDisposition>,
    pub close_reason: Option<String>,
    pub revision: u64,
    pub created_at_ms: u64,
    pub first_response_at_ms: Option<u64>,
    pub closed_at_ms: Option<u64>,
    pub updated_at_ms: u64,
    pub context: FrozenContext,
    pub snapshot_evidence: EvidenceRef,
    pub evidence: Vec<EvidenceRef>,
    pub comments: Vec<ReportComment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSla {
    pub age_ms: u64,
    pub first_response_due_ms: u64,
    pub first_response_overdue: bool,
    pub first_response_ms: Option<u64>,
    pub resolution_due_ms: u64,
    pub resolution_overdue: bool,
    pub resolution_ms: Option<u64>,
}

impl ReportRecord {
    pub fn sla(&self, now: u64) -> ReportSla {
        let priority_factor = match self.priority {
            ReportPriority::Low => 2,
            ReportPriority::Normal => 1,
            ReportPriority::High | ReportPriority::Urgent => 1,
        };
        let first_due = self
            .created_at_ms
            .saturating_add(REPORT_SLA_FIRST_RESPONSE_MS * priority_factor);
        let resolution_due = self
            .created_at_ms
            .saturating_add(REPORT_SLA_RESOLUTION_MS * priority_factor);
        let first_response_ms = self
            .first_response_at_ms
            .map(|t| t.saturating_sub(self.created_at_ms));
        let resolution_ms = self
            .closed_at_ms
            .map(|t| t.saturating_sub(self.created_at_ms));
        let first_response_overdue = match self.first_response_at_ms {
            Some(t) => t > first_due,
            None => now > first_due && self.state != ReportState::Closed,
        };
        let resolution_overdue = match self.closed_at_ms {
            Some(t) => t > resolution_due,
            None => now > resolution_due,
        };
        ReportSla {
            age_ms: now.saturating_sub(self.created_at_ms),
            first_response_due_ms: first_due,
            first_response_overdue,
            first_response_ms,
            resolution_due_ms: resolution_due,
            resolution_overdue,
            resolution_ms,
        }
    }
}

pub fn load_frozen_context(store: &Store, report: &ReportRecord) -> Result<FrozenContext, String> {
    let evidence_id = &report.snapshot_evidence.id;
    let record = store.verify_evidence(evidence_id)?;
    if record.sha256 != report.snapshot_evidence.sha256 {
        return Err(format!("evidence {evidence_id} hash mismatch"));
    }
    serde_json::from_slice(&record.body).map_err(|e| format!("frozen context decode: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnticheatViolation {
    pub id: String,
    pub server_id: String,
    pub suspect_id: String,
    pub suspect_name: String,
    pub check: String,
    pub detail: String,
    pub ping_ms: u32,
    pub tps: f64,
    pub flagged_at_ms: u64,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnticheatDecisionRecord {
    pub group_key: String,
    pub suspect_id: String,
    pub check: String,
    pub verdict: AnticheatVerdict,
    pub reason: Option<String>,
    pub note: Option<String>,
    pub reviewer_id: String,
    pub evidence: Vec<EvidenceRef>,
    pub revision: u64,
    pub decided_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnticheatGroup {
    pub group_key: String,
    pub suspect_id: String,
    pub suspect_name: String,
    pub check: String,
    pub count: u32,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub server_id: String,
    pub ping_ms: u32,
    pub tps: f64,
    pub latest_detail: String,
    pub evidence: Vec<EvidenceRef>,
    pub verdict: Option<AnticheatVerdict>,
    pub verdict_reason: Option<String>,
    pub reviewed_by: Option<String>,
    pub revision: u64,
}

pub fn anticheat_group_key(server_id: &str, suspect_id: &str, check: &str) -> String {
    format!("{server_id}::{suspect_id}::{check}")
}

pub fn build_anticheat_groups(
    violations: &[AnticheatViolation],
    decisions: &BTreeMap<String, AnticheatDecisionRecord>,
    revisions: &HashMap<String, u64>,
) -> Vec<AnticheatGroup> {
    build_anticheat_groups_filtered(violations, decisions, revisions, |_| true)
}

pub fn build_anticheat_groups_for_scope(
    violations: &[AnticheatViolation],
    decisions: &BTreeMap<String, AnticheatDecisionRecord>,
    revisions: &HashMap<String, u64>,
    server_scope: Option<&str>,
) -> Vec<AnticheatGroup> {
    build_anticheat_groups_filtered(violations, decisions, revisions, |server_id| {
        server_scope.is_none_or(|scope| server_id == scope)
    })
}

pub fn build_anticheat_groups_for_servers(
    violations: &[AnticheatViolation],
    decisions: &BTreeMap<String, AnticheatDecisionRecord>,
    revisions: &HashMap<String, u64>,
    allowed_servers: &[String],
) -> Vec<AnticheatGroup> {
    build_anticheat_groups_filtered(violations, decisions, revisions, |server_id| {
        allowed_servers.iter().any(|allowed| allowed == server_id)
    })
}

fn build_anticheat_groups_filtered<F: Fn(&str) -> bool>(
    violations: &[AnticheatViolation],
    decisions: &BTreeMap<String, AnticheatDecisionRecord>,
    revisions: &HashMap<String, u64>,
    allow_server: F,
) -> Vec<AnticheatGroup> {
    let mut groups: BTreeMap<String, Vec<&AnticheatViolation>> = BTreeMap::new();
    for v in violations {
        if !allow_server(&v.server_id) {
            continue;
        }
        groups
            .entry(anticheat_group_key(&v.server_id, &v.suspect_id, &v.check))
            .or_default()
            .push(v);
    }
    let mut out = Vec::new();
    for (key, items) in groups {
        let first = items.iter().min_by_key(|v| v.flagged_at_ms).unwrap();
        let last = items.iter().max_by_key(|v| v.flagged_at_ms).unwrap();
        let mut evidence = Vec::new();
        for item in &items {
            for ev in &item.evidence {
                if !evidence.iter().any(|e: &EvidenceRef| e.id == ev.id) {
                    evidence.push(ev.clone());
                }
            }
        }
        let decision = decisions.get(&key);
        if let Some(d) = decision {
            for ev in &d.evidence {
                if !evidence.iter().any(|e| e.id == ev.id) {
                    evidence.push(ev.clone());
                }
            }
        }
        let revision = revisions
            .get(&format!("anticheat:{key}"))
            .copied()
            .unwrap_or(1);
        out.push(AnticheatGroup {
            group_key: key,
            suspect_id: first.suspect_id.clone(),
            suspect_name: first.suspect_name.clone(),
            check: first.check.clone(),
            count: items.len() as u32,
            first_seen_ms: first.flagged_at_ms,
            last_seen_ms: last.flagged_at_ms,
            server_id: last.server_id.clone(),
            ping_ms: last.ping_ms,
            tps: last.tps,
            latest_detail: last.detail.clone(),
            evidence,
            verdict: decision.map(|d| d.verdict),
            verdict_reason: decision.and_then(|d| d.reason.clone()),
            reviewed_by: decision.map(|d| d.reviewer_id.clone()),
            revision,
        });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyFlowBucket {
    pub label: String,
    pub amount: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyAccount {
    pub player_id: String,
    pub name: String,
    pub balance: i64,
    pub created_at_ms: u64,
    pub last_tx_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyTransfer {
    pub id: String,
    pub from_player_id: String,
    pub to_player_id: String,
    pub amount: i64,
    pub escrow_key: String,
    pub kind: String,
    pub ts_ms: u64,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyAnomaly {
    pub anomaly_id: String,
    pub kind: String,
    pub player_id: String,
    pub player_name: String,
    pub severity: String,
    pub summary: String,
    pub detected_at_ms: u64,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConservationCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyAnomalyView {
    #[serde(flatten)]
    pub anomaly: EconomyAnomaly,
    pub linked_case_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyHealthView {
    pub read_only: bool,
    pub generated_at_ms: u64,
    pub total_supply: i64,
    pub faucets: Vec<EconomyFlowBucket>,
    pub sinks: Vec<EconomyFlowBucket>,
    pub faucet_total: i64,
    pub sink_total: i64,
    pub top_balances: Vec<EconomyAccount>,
    pub top_transfers: Vec<EconomyTransfer>,
    pub new_account_spikes: Vec<EconomyAccount>,
    pub item_mint_sink: Vec<EconomyFlowBucket>,
    pub conservation_checks: Vec<ConservationCheck>,
    pub conservation_ok: bool,
    pub anomalies: Vec<EconomyAnomalyView>,
    pub cases: Vec<EconomyCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyLedger {
    pub accounts: Vec<EconomyAccount>,
    pub transfers: Vec<EconomyTransfer>,
    pub faucets: Vec<EconomyFlowBucket>,
    pub sinks: Vec<EconomyFlowBucket>,
    pub item_mint_sink: Vec<EconomyFlowBucket>,
    pub anomalies: Vec<EconomyAnomaly>,
    pub cases: BTreeMap<String, EconomyCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseNote {
    pub actor_id: String,
    pub body: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomyCase {
    pub case_id: String,
    pub title: String,
    pub subject_player_id: String,
    pub status: EconomyCaseStatus,
    pub owner: Option<String>,
    pub notes: Vec<CaseNote>,
    pub evidence: Vec<EvidenceRef>,
    pub linked_report_ids: Vec<String>,
    pub linked_players: Vec<String>,
    pub linked_anomaly_ids: Vec<String>,
    pub conclusion: Option<String>,
    pub revision: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub created_by: String,
}

pub fn economy_health(ledger: &EconomyLedger, now: u64) -> EconomyHealthView {
    let total_supply: i64 = ledger.accounts.iter().map(|a| a.balance).sum();
    let mut top_balances = ledger.accounts.clone();
    top_balances.sort_by(|a, b| {
        b.balance
            .cmp(&a.balance)
            .then(a.player_id.cmp(&b.player_id))
    });
    top_balances.truncate(10);
    let mut top_transfers = ledger.transfers.clone();
    top_transfers.sort_by(|a, b| b.amount.cmp(&a.amount).then(a.id.cmp(&b.id)));
    top_transfers.truncate(10);
    let mut spikes: Vec<EconomyAccount> = ledger
        .accounts
        .iter()
        .filter(|a| a.created_at_ms >= now.saturating_sub(24 * 3600 * 1000) && a.balance >= 50_000)
        .cloned()
        .collect();
    spikes.sort_by(|a, b| {
        b.balance
            .cmp(&a.balance)
            .then(a.player_id.cmp(&b.player_id))
    });

    let negative: Vec<&EconomyAccount> = ledger.accounts.iter().filter(|a| a.balance < 0).collect();
    let mut seen_keys = std::collections::HashSet::new();
    let mut dup_keys = Vec::new();
    for t in &ledger.transfers {
        if !seen_keys.insert(t.escrow_key.as_str()) {
            dup_keys.push(t.escrow_key.clone());
        }
    }
    let faucet_total: i64 = ledger.faucets.iter().map(|f| f.amount).sum();
    let sink_total: i64 = ledger.sinks.iter().map(|s| s.amount).sum();
    let conservation_ok = negative.is_empty() && dup_keys.is_empty();
    let conservation_checks = vec![
        ConservationCheck {
            name: "no_negative_balance".into(),
            ok: negative.is_empty(),
            detail: if negative.is_empty() {
                "all account balances >= 0".into()
            } else {
                format!("{} account(s) negative", negative.len())
            },
        },
        ConservationCheck {
            name: "no_duplicate_escrow_key".into(),
            ok: dup_keys.is_empty(),
            detail: if dup_keys.is_empty() {
                "all escrow keys unique".into()
            } else {
                format!("duplicate escrow keys: {}", dup_keys.join(", "))
            },
        },
        ConservationCheck {
            name: "supply_matches_flows".into(),
            ok: total_supply == faucet_total - sink_total,
            detail: format!("supply {total_supply} vs faucets {faucet_total} - sinks {sink_total}"),
        },
    ];
    let conservation_ok = conservation_ok && total_supply == faucet_total - sink_total;

    let anomalies = ledger
        .anomalies
        .iter()
        .map(|a| {
            let linked = ledger
                .cases
                .values()
                .find(|c| c.linked_anomaly_ids.contains(&a.anomaly_id))
                .map(|c| c.case_id.clone());
            EconomyAnomalyView {
                anomaly: a.clone(),
                linked_case_id: linked,
            }
        })
        .collect();
    let mut cases: Vec<EconomyCase> = ledger.cases.values().cloned().collect();
    cases.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then(a.case_id.cmp(&b.case_id))
    });

    EconomyHealthView {
        read_only: true,
        generated_at_ms: now,
        total_supply,
        faucets: ledger.faucets.clone(),
        sinks: ledger.sinks.clone(),
        faucet_total,
        sink_total,
        top_balances,
        top_transfers,
        new_account_spikes: spikes,
        item_mint_sink: ledger.item_mint_sink.clone(),
        conservation_checks,
        conservation_ok,
        anomalies,
        cases,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreProtectSummary {
    pub player_id: String,
    pub server_id: String,
    pub actions_24h: u32,
    pub blocks_placed: u32,
    pub blocks_broken: u32,
    pub containers_accessed: u32,
    pub last_action_ms: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaffHandover {
    pub revision: u64,
    pub note: String,
    pub unresolved_items: Vec<String>,
    pub actor_id: String,
    pub written_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaffLoad {
    pub staff_id: String,
    pub claimed: u32,
    pub escalated: u32,
    pub closed: u32,
    pub open: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaffOpsView {
    pub now_ms: u64,
    pub queues: Vec<ReportRecord>,
    pub unclaimed_aging: Vec<ReportRecord>,
    pub sla_overdue: Vec<ReportRecord>,
    pub staff_load: Vec<StaffLoad>,
    pub handover: Option<StaffHandover>,
}

pub fn staff_ops_view(
    reports: &BTreeMap<String, ReportRecord>,
    handover: Option<&StaffHandover>,
    now: u64,
) -> StaffOpsView {
    let mut queues: Vec<ReportRecord> = reports.values().cloned().collect();
    queues.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then(a.report_id.cmp(&b.report_id))
    });
    let unclaimed_aging: Vec<ReportRecord> = queues
        .iter()
        .filter(|r| r.state == ReportState::New && r.assigned_to.is_none())
        .cloned()
        .collect();
    let sla_overdue: Vec<ReportRecord> = queues
        .iter()
        .filter(|r| {
            let sla = r.sla(now);
            sla.first_response_overdue || sla.resolution_overdue
        })
        .cloned()
        .collect();
    let mut loads: BTreeMap<String, StaffLoad> = BTreeMap::new();
    for r in reports.values() {
        if let Some(staff) = &r.assigned_to {
            let entry = loads.entry(staff.clone()).or_insert(StaffLoad {
                staff_id: staff.clone(),
                claimed: 0,
                escalated: 0,
                closed: 0,
                open: 0,
            });
            match r.state {
                ReportState::Claimed => {
                    entry.claimed += 1;
                    entry.open += 1;
                }
                ReportState::Escalated => {
                    entry.escalated += 1;
                    entry.open += 1;
                }
                ReportState::Closed => entry.closed += 1,
                ReportState::New => entry.open += 1,
            }
        }
    }
    let staff_load: Vec<StaffLoad> = loads.into_values().collect();
    StaffOpsView {
        now_ms: now,
        queues,
        unclaimed_aging,
        sla_overdue,
        staff_load,
        handover: handover.cloned(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppealRecord {
    pub appeal_id: String,
    pub player_id: String,
    pub player_name: String,
    pub punishment_id: String,
    pub server_id: String,
    pub original_op: String,
    pub original_reason: String,
    pub reason: String,
    pub state: String,
    pub decision: Option<AppealDecision>,
    pub decision_reason: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at_ms: Option<u64>,
    pub revision: u64,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveOpsRecord {
    pub schedule_id: String,
    pub server_id: String,
    pub at_ms: u64,
    pub timezone: String,
    pub action: LiveOpsAction,
    pub message: Option<String>,
    pub status: String,
    pub created_by: String,
    pub created_at_ms: u64,
    pub cancelled_by: Option<String>,
    pub cancelled_at_ms: Option<u64>,
    pub cancel_reason: Option<String>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnmaskRecord {
    pub server_id: String,
    pub player_id: String,
    pub ip: String,
    pub actor_id: String,
    pub reason: String,
    pub unmasked_at_ms: u64,
    pub audit_event_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlayerTimelineItem {
    pub ts_ms: u64,
    pub kind: String,
    pub summary: String,
    pub actor_id: Option<String>,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Player360View {
    pub server_id: String,
    pub player_id: String,
    pub name: String,
    pub online: bool,
    pub last_seen_ms: u64,
    pub playtime_secs: u64,
    pub ping_ms: u32,
    pub operator: bool,
    pub ip_masked: String,
    pub ip_unmasked: Option<String>,
    pub unmasked_at_ms: Option<u64>,
    pub unmasked_by: Option<String>,
    pub punishments: Vec<Punishment>,
    pub reports: Vec<ReportRecord>,
    pub anticheat_groups: Vec<AnticheatGroup>,
    pub coreprotect: Vec<CoreProtectSummary>,
    pub economy_accounts: Vec<EconomyAccount>,
    pub economy_transfers: Vec<EconomyTransfer>,
    pub evidence: Vec<EvidenceRef>,
    pub timeline: Vec<PlayerTimelineItem>,
}

pub fn masked_ip_for_player(player_id: &str) -> &'static str {
    match player_id {
        ELYRA => "203.0.113.•••",
        KESTREL => "198.51.100.•••",
        _ => "198.51.100.•••",
    }
}

/// Public unmasked IP for fixture/production profiles. Only call after authorization.
pub fn unmask_ip_for(player_id: &str, ip_masked: &str) -> String {
    let octet = (sha256_hex(player_id.as_bytes()).as_bytes()[..2]
        .iter()
        .fold(0u16, |acc, b| acc.wrapping_mul(31).wrapping_add(*b as u16))
        % 240)
        + 2;
    if let Some(prefix) = ip_masked.strip_suffix("•••") {
        let prefix = prefix.trim_end_matches('.');
        if !prefix.is_empty() {
            return format!("{prefix}.{octet}");
        }
    }
    format!("198.51.100.{octet}")
}

pub fn validate_note(input: &str, max_bytes: usize) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("note must not be empty".into());
    }
    if trimmed.len() > max_bytes {
        return Err(format!("note exceeds {max_bytes} bytes"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err("note contains disallowed control characters".into());
    }
    Ok(trimmed.to_string())
}

pub fn validate_timezone(tz: &str) -> bool {
    let tz = tz.trim();
    if tz.is_empty() || tz.len() > 64 {
        return false;
    }
    if tz == "UTC" || tz == "GMT" || tz == "Etc/UTC" || tz == "Etc/GMT" {
        return true;
    }
    let Some((region, city)) = tz.split_once('/') else {
        return false;
    };
    const REGIONS: &[&str] = &[
        "Africa",
        "America",
        "Antarctica",
        "Arctic",
        "Asia",
        "Atlantic",
        "Australia",
        "Canada",
        "Europe",
        "Indian",
        "Pacific",
        "US",
    ];
    REGIONS.contains(&region)
        && !city.is_empty()
        && city.len() <= 48
        && city
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+')
}

#[allow(clippy::too_many_arguments)]
pub fn make_evidence(
    store: &Store,
    id: &str,
    kind: EvidenceKind,
    server_id: &str,
    body: &[u8],
    media_type: &str,
    collected_at_ms: u64,
    plugin_id: &str,
) -> EvidenceRef {
    let sha = sha256_hex(body);
    let _ = store.put_evidence_with_id(
        id,
        crate::mutations::evidence_kind_str(kind),
        Some(server_id),
        &sha,
        media_type,
        body,
        collected_at_ms,
    );
    EvidenceRef {
        id: id.to_string(),
        kind,
        source: EvidenceSource {
            server_id: Some(server_id.to_string()),
            node_id: Some("pc-fixe".to_string()),
            plugin_id: Some(plugin_id.to_string()),
        },
        collected_at_ms,
        sha256: sha,
        size_bytes: body.len() as u64,
        media_type: media_type.to_string(),
        viewer_href: format!("/evidence/{id}"),
        redactions: vec![Redaction::IpAddress],
    }
}

pub struct SeedData {
    pub reports: BTreeMap<String, ReportRecord>,
    pub anticheat_violations: Vec<AnticheatViolation>,
    pub economy: EconomyLedger,
    pub coreprotect: Vec<CoreProtectSummary>,
    pub appeals: BTreeMap<String, AppealRecord>,
    pub staff_handover: Option<StaffHandover>,
    pub revisions: HashMap<String, u64>,
}

const ELYRA: &str = "018f9f64-4e7a-7c1a-9f0d-111111111111";
const KESTREL: &str = "018f9f64-4e7a-7c1a-9f0d-222222222222";
const SPROUT: &str = "018f9f64-4e7a-7c1a-9f0d-333333333333";

pub fn seed_fixtures(store: &Store, now: u64) -> SeedData {
    let mut revisions = HashMap::new();

    // Frozen report contexts are stored once as immutable evidence blobs.
    let ctx_one = FrozenContext {
        captured_at_ms: now.saturating_sub(12 * 60 * 1000),
        chat: FrozenSource::available(
            json!([{"ts_ms": now.saturating_sub(12*60*1000), "speaker": "Kestrel", "text": "buying emeralds for 500 each at spawn"}]),
            now.saturating_sub(12 * 60 * 1000),
        ),
        inventory: FrozenSource::available(
            json!({"snapshot": "offline", "items": 14, "suspicious": ["minecraft:emerald_block x64"]}),
            now.saturating_sub(12 * 60 * 1000),
        ),
        location: FrozenSource::available(
            json!({"dimension": "minecraft:overworld", "x": 120, "y": 64, "z": -340}),
            now.saturating_sub(12 * 60 * 1000),
        ),
        ping_tps: FrozenSource::available(
            json!({"ping_ms": 28, "tps": 19.4, "players_online": 42}),
            now.saturating_sub(12 * 60 * 1000),
        ),
        combat_log: FrozenSource::unavailable("combat log source offline at capture time"),
        coreprotect: FrozenSource::available(
            json!({"blocks_placed": 31, "containers_accessed": 4}),
            now.saturating_sub(12 * 60 * 1000),
        ),
    };
    let ctx_one_bytes = serde_json::to_vec(&ctx_one).unwrap_or_default();
    let ev_one = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000b01",
        EvidenceKind::ReportSnapshot,
        "smp-main",
        &ctx_one_bytes,
        "application/json",
        ctx_one.captured_at_ms,
        "sunrise-panel",
    );
    let rpt_one = ReportRecord {
        report_id: "rpt-0001".into(),
        server_id: "smp-main".into(),
        source_plugin: "sunrise-chat".into(),
        reporter_id: KESTREL.into(),
        reporter_name: "Kestrel".into(),
        subject_player_id: ELYRA.into(),
        subject_name: "Elyra".into(),
        category: "chat".into(),
        reason: "Suspected RMT advertisement in global chat".into(),
        priority: ReportPriority::High,
        state: ReportState::New,
        assigned_to: None,
        escalated_to: None,
        disposition: None,
        close_reason: None,
        revision: 1,
        created_at_ms: now.saturating_sub(12 * 60 * 1000),
        first_response_at_ms: None,
        closed_at_ms: None,
        updated_at_ms: now.saturating_sub(12 * 60 * 1000),
        context: ctx_one,
        snapshot_evidence: ev_one,
        evidence: Vec::new(),
        comments: Vec::new(),
    };
    revisions.insert("report:rpt-0001".into(), 1);

    let ctx_two = FrozenContext {
        captured_at_ms: now.saturating_sub(90 * 60 * 1000),
        chat: FrozenSource::unavailable("chat source offline at capture time"),
        inventory: FrozenSource::available(json!({"items": 3}), now.saturating_sub(90 * 60 * 1000)),
        location: FrozenSource::available(
            json!({"dimension": "minecraft:overworld", "x": -50, "y": 70, "z": 220}),
            now.saturating_sub(90 * 60 * 1000),
        ),
        ping_tps: FrozenSource::available(
            json!({"ping_ms": 55, "tps": 18.2, "players_online": 17}),
            now.saturating_sub(90 * 60 * 1000),
        ),
        combat_log: FrozenSource::available(
            json!({"hits": 7, "target": "Elyra"}),
            now.saturating_sub(90 * 60 * 1000),
        ),
        coreprotect: FrozenSource::unavailable("coreprotect query timed out at capture time"),
    };
    let ctx_two_bytes = serde_json::to_vec(&ctx_two).unwrap_or_default();
    let ev_two = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000b02",
        EvidenceKind::ReportSnapshot,
        "smp-main",
        &ctx_two_bytes,
        "application/json",
        ctx_two.captured_at_ms,
        "sunrise-panel",
    );
    let rpt_two = ReportRecord {
        report_id: "rpt-0002".into(),
        server_id: "smp-main".into(),
        source_plugin: "sunrise-moderation".into(),
        reporter_id: ELYRA.into(),
        reporter_name: "Elyra".into(),
        subject_player_id: KESTREL.into(),
        subject_name: "Kestrel".into(),
        category: "griefing".into(),
        reason: "Suspected chest theft near spawn".into(),
        priority: ReportPriority::Normal,
        state: ReportState::Claimed,
        assigned_to: Some("moderator:mod-1".into()),
        escalated_to: None,
        disposition: None,
        close_reason: None,
        revision: 2,
        created_at_ms: now.saturating_sub(90 * 60 * 1000),
        first_response_at_ms: Some(now.saturating_sub(70 * 60 * 1000)),
        closed_at_ms: None,
        updated_at_ms: now.saturating_sub(70 * 60 * 1000),
        context: ctx_two,
        snapshot_evidence: ev_two,
        evidence: Vec::new(),
        comments: vec![ReportComment {
            id: "rc-0001".into(),
            actor_id: "moderator:mod-1".into(),
            body: "Claimed for investigation".into(),
            created_at_ms: now.saturating_sub(70 * 60 * 1000),
        }],
    };
    revisions.insert("report:rpt-0002".into(), 2);
    let ctx_three = FrozenContext {
        captured_at_ms: now.saturating_sub(5 * 3600 * 1000),
        chat: FrozenSource::unavailable("chat source offline at capture time"),
        inventory: FrozenSource::unavailable("inventory source offline at capture time"),
        location: FrozenSource::available(
            json!({"dimension": "minecraft:overworld", "x": 5, "y": 64, "z": 5}),
            now.saturating_sub(5 * 3600 * 1000),
        ),
        ping_tps: FrozenSource::available(
            json!({"ping_ms": 70, "tps": 19.0, "players_online": 12}),
            now.saturating_sub(5 * 3600 * 1000),
        ),
        combat_log: FrozenSource::unavailable("combat log source offline at capture time"),
        coreprotect: FrozenSource::available(
            json!({"blocks_placed": 2, "containers_accessed": 0}),
            now.saturating_sub(5 * 3600 * 1000),
        ),
    };
    let ctx_three_bytes = serde_json::to_vec(&ctx_three).unwrap_or_default();
    let ev_three = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000b03",
        EvidenceKind::ReportSnapshot,
        "smp-main",
        &ctx_three_bytes,
        "application/json",
        ctx_three.captured_at_ms,
        "sunrise-panel",
    );
    let rpt_three = ReportRecord {
        report_id: "rpt-0003".into(),
        server_id: "smp-main".into(),
        source_plugin: "sunrise-chat".into(),
        reporter_id: KESTREL.into(),
        reporter_name: "Kestrel".into(),
        subject_player_id: "018f9f64-4e7a-7c1a-9f0d-444444444444".into(),
        subject_name: "Wren".into(),
        category: "chat".into(),
        reason: "Old unclaimed report awaiting first response".into(),
        priority: ReportPriority::Urgent,
        state: ReportState::New,
        assigned_to: None,
        escalated_to: None,
        disposition: None,
        close_reason: None,
        revision: 1,
        created_at_ms: now.saturating_sub(5 * 3600 * 1000),
        first_response_at_ms: None,
        closed_at_ms: None,
        updated_at_ms: now.saturating_sub(5 * 3600 * 1000),
        context: ctx_three,
        snapshot_evidence: ev_three,
        evidence: Vec::new(),
        comments: Vec::new(),
    };
    revisions.insert("report:rpt-0003".into(), 1);
    let mut reports = BTreeMap::new();
    reports.insert(rpt_one.report_id.clone(), rpt_one);
    reports.insert(rpt_two.report_id.clone(), rpt_two);
    reports.insert(rpt_three.report_id.clone(), rpt_three);

    // Anti-cheat violations grouped by (suspect, check).
    let ac_ev = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000c01",
        EvidenceKind::CombatLogSlice,
        "smp-main",
        br#"{"slice":"reach flags"}"#,
        "application/json",
        now.saturating_sub(5 * 60 * 1000),
        "sunrise-anticheat",
    );
    let ac_ev2 = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000c02",
        EvidenceKind::CombatLogSlice,
        "smp-main",
        br#"{"slice":"position flags"}"#,
        "application/json",
        now.saturating_sub(2 * 60 * 1000),
        "sunrise-anticheat",
    );
    let anticheat_violations = vec![
        AnticheatViolation {
            id: "ac-0001".into(),
            server_id: "smp-main".into(),
            suspect_id: ELYRA.into(),
            suspect_name: "Elyra".into(),
            check: "reach".into(),
            detail: "distance 4.2 blocks".into(),
            ping_ms: 180,
            tps: 19.8,
            flagged_at_ms: now.saturating_sub(15 * 60 * 1000),
            evidence: vec![ac_ev.clone()],
        },
        AnticheatViolation {
            id: "ac-0002".into(),
            server_id: "smp-main".into(),
            suspect_id: ELYRA.into(),
            suspect_name: "Elyra".into(),
            check: "reach".into(),
            detail: "distance 4.6 blocks".into(),
            ping_ms: 182,
            tps: 19.7,
            flagged_at_ms: now.saturating_sub(10 * 60 * 1000),
            evidence: vec![ac_ev.clone()],
        },
        AnticheatViolation {
            id: "ac-0003".into(),
            server_id: "smp-main".into(),
            suspect_id: ELYRA.into(),
            suspect_name: "Elyra".into(),
            check: "reach".into(),
            detail: "distance 4.9 blocks".into(),
            ping_ms: 184,
            tps: 19.6,
            flagged_at_ms: now.saturating_sub(5 * 60 * 1000),
            evidence: vec![ac_ev.clone()],
        },
        AnticheatViolation {
            id: "ac-0004".into(),
            server_id: "smp-main".into(),
            suspect_id: KESTREL.into(),
            suspect_name: "Kestrel".into(),
            check: "flight".into(),
            detail: "hover 14 ticks".into(),
            ping_ms: 55,
            tps: 18.2,
            flagged_at_ms: now.saturating_sub(3 * 60 * 1000),
            evidence: vec![ac_ev2],
        },
        AnticheatViolation {
            id: "ac-0005".into(),
            server_id: "smp-main".into(),
            suspect_id: SPROUT.into(),
            suspect_name: "Sprout".into(),
            check: "unknown_check".into(),
            detail: "unrecognized plugin check; handled as human review".into(),
            ping_ms: 90,
            tps: 19.1,
            flagged_at_ms: now.saturating_sub(60 * 1000),
            evidence: vec![ac_ev],
        },
    ];

    // Economy fixture: canonical ledger conserves supply and has unique escrow keys.
    let ledger_ev = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000d01",
        EvidenceKind::MarketLedgerSlice,
        "smp-main",
        br#"{"escrow":"ledger slice","window":"24h"}"#,
        "application/json",
        now.saturating_sub(30 * 60 * 1000),
        "sunrise-vault",
    );
    let mint_ev = make_evidence(
        store,
        "0195f1f2-0000-7000-8000-000000000d02",
        EvidenceKind::MarketLedgerSlice,
        "smp-main",
        br#"{"mint":"unbacked emerald block","player":"Sprout"}"#,
        "application/json",
        now.saturating_sub(20 * 60 * 1000),
        "sunrise-market",
    );
    let accounts = vec![
        EconomyAccount {
            player_id: ELYRA.into(),
            name: "Elyra".into(),
            balance: 125_000,
            created_at_ms: now.saturating_sub(90 * 24 * 3600 * 1000),
            last_tx_ms: now.saturating_sub(20 * 60 * 1000),
        },
        EconomyAccount {
            player_id: KESTREL.into(),
            name: "Kestrel".into(),
            balance: 48_000,
            created_at_ms: now.saturating_sub(140 * 24 * 3600 * 1000),
            last_tx_ms: now.saturating_sub(45 * 60 * 1000),
        },
        EconomyAccount {
            player_id: SPROUT.into(),
            name: "Sprout".into(),
            balance: 90_000,
            created_at_ms: now.saturating_sub(2 * 3600 * 1000),
            last_tx_ms: now.saturating_sub(15 * 60 * 1000),
        },
        EconomyAccount {
            player_id: "018f9f64-4e7a-7c1a-9f0d-444444444444".into(),
            name: "Wren".into(),
            balance: 7_000,
            created_at_ms: now.saturating_sub(20 * 24 * 3600 * 1000),
            last_tx_ms: now.saturating_sub(3 * 3600 * 1000),
        },
    ];
    let transfers = vec![
        EconomyTransfer {
            id: "tx-0001".into(),
            from_player_id: ELYRA.into(),
            to_player_id: KESTREL.into(),
            amount: 5_000,
            escrow_key: "esc-0001".into(),
            kind: "market_sale".into(),
            ts_ms: now.saturating_sub(40 * 60 * 1000),
            evidence_id: Some(ledger_ev.id.clone()),
        },
        EconomyTransfer {
            id: "tx-0002".into(),
            from_player_id: KESTREL.into(),
            to_player_id: SPROUT.into(),
            amount: 12_000,
            escrow_key: "esc-0002".into(),
            kind: "market_sale".into(),
            ts_ms: now.saturating_sub(30 * 60 * 1000),
            evidence_id: Some(ledger_ev.id.clone()),
        },
        EconomyTransfer {
            id: "tx-0003".into(),
            from_player_id: SPROUT.into(),
            to_player_id: ELYRA.into(),
            amount: 2_500,
            escrow_key: "esc-0003".into(),
            kind: "auction".into(),
            ts_ms: now.saturating_sub(15 * 60 * 1000),
            evidence_id: Some(ledger_ev.id.clone()),
        },
    ];
    let faucets = vec![
        EconomyFlowBucket {
            label: "server_sell".into(),
            amount: 180_000,
        },
        EconomyFlowBucket {
            label: "voting_rewards".into(),
            amount: 70_000,
        },
        EconomyFlowBucket {
            label: "new_player_grant".into(),
            amount: 50_000,
        },
    ];
    let sinks = vec![
        EconomyFlowBucket {
            label: "market_tax".into(),
            amount: 18_000,
        },
        EconomyFlowBucket {
            label: "shop_purchases".into(),
            amount: 12_000,
        },
    ];
    let item_mint_sink = vec![
        EconomyFlowBucket {
            label: "emerald_block_minted".into(),
            amount: 512,
        },
        EconomyFlowBucket {
            label: "emerald_block_sunk".into(),
            amount: 96,
        },
    ];
    let anomalies = vec![
        EconomyAnomaly {
            anomaly_id: "anom-0001".into(),
            kind: "new_account_wealth_spike".into(),
            player_id: SPROUT.into(),
            player_name: "Sprout".into(),
            severity: "high".into(),
            summary: "New account accumulated 90000 within 2 hours of first join".into(),
            detected_at_ms: now.saturating_sub(25 * 60 * 1000),
            evidence: ledger_ev,
        },
        EconomyAnomaly {
            anomaly_id: "anom-0002".into(),
            kind: "item_mint_without_sink".into(),
            player_id: SPROUT.into(),
            player_name: "Sprout".into(),
            severity: "high".into(),
            summary: "Emerald block mint volume exceeds sink volume".into(),
            detected_at_ms: now.saturating_sub(20 * 60 * 1000),
            evidence: mint_ev,
        },
    ];
    let economy = EconomyLedger {
        accounts,
        transfers,
        faucets,
        sinks,
        item_mint_sink,
        anomalies,
        cases: BTreeMap::new(),
    };

    let coreprotect = vec![
        CoreProtectSummary {
            player_id: ELYRA.into(),
            server_id: "smp-main".into(),
            actions_24h: 214,
            blocks_placed: 131,
            blocks_broken: 62,
            containers_accessed: 21,
            last_action_ms: now.saturating_sub(8 * 60 * 1000),
            summary: "31 placed, 4 container opens in spawn region".into(),
        },
        CoreProtectSummary {
            player_id: KESTREL.into(),
            server_id: "smp-main".into(),
            actions_24h: 88,
            blocks_placed: 44,
            blocks_broken: 31,
            containers_accessed: 13,
            last_action_ms: now.saturating_sub(35 * 60 * 1000),
            summary: "Chest access near spawn at 14:55".into(),
        },
    ];

    let appeals = BTreeMap::new();
    let staff_handover = Some(StaffHandover {
        revision: 1,
        note: "Watch the emerald market and two open reports overnight.".into(),
        unresolved_items: vec![
            "rpt-0001 waiting for claim".into(),
            "anom-0001 new-account spike needs EconomyCase".into(),
        ],
        actor_id: "system:fixture".into(),
        written_at_ms: now.saturating_sub(25 * 60 * 1000),
    });
    revisions.insert("staff:handover".into(), 1);

    SeedData {
        reports,
        anticheat_violations,
        economy,
        coreprotect,
        appeals,
        staff_handover,
        revisions,
    }
}

pub fn permission_required_for_page(permission: Permission) -> &'static str {
    permission.as_str()
}

pub fn audit_kind_label(kind: crate::wire::ActionKind) -> &'static str {
    action_kind_name(kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::EvidenceRef;

    fn sample_report(now: u64) -> ReportRecord {
        let ctx = FrozenContext {
            captured_at_ms: now,
            chat: FrozenSource::available(json!([]), now),
            inventory: FrozenSource::unavailable("inventory source offline"),
            location: FrozenSource::available(json!({"x": 1}), now),
            ping_tps: FrozenSource::available(json!({"tps": 19.9}), now),
            combat_log: FrozenSource::unavailable("combat offline"),
            coreprotect: FrozenSource::available(json!({"actions": 1}), now),
        };
        ReportRecord {
            report_id: "r-unit".into(),
            server_id: "smp-main".into(),
            source_plugin: "sunrise-chat".into(),
            reporter_id: "reporter".into(),
            reporter_name: "Reporter".into(),
            subject_player_id: "subject".into(),
            subject_name: "Subject".into(),
            category: "chat".into(),
            reason: "test".into(),
            priority: ReportPriority::Normal,
            state: ReportState::New,
            assigned_to: None,
            escalated_to: None,
            disposition: None,
            close_reason: None,
            revision: 1,
            created_at_ms: now - 1000,
            first_response_at_ms: None,
            closed_at_ms: None,
            updated_at_ms: now - 1000,
            context: ctx,
            snapshot_evidence: EvidenceRef {
                id: "0195f1f2-0000-7000-8000-000000000001".into(),
                kind: EvidenceKind::ReportSnapshot,
                source: EvidenceSource {
                    server_id: Some("smp-main".into()),
                    node_id: None,
                    plugin_id: None,
                },
                collected_at_ms: now,
                sha256: "0".repeat(64),
                size_bytes: 1,
                media_type: "application/json".into(),
                viewer_href: "/evidence/0195f1f2-0000-7000-8000-000000000001".into(),
                redactions: vec![],
            },
            evidence: vec![],
            comments: vec![],
        }
    }

    #[test]
    fn unit_sla_is_deterministic_from_transitions() {
        let now = 1_000_000;
        let mut r = sample_report(now);
        let sla = r.sla(now);
        assert_eq!(sla.age_ms, 1000);
        assert!(!sla.first_response_overdue);
        assert!(!sla.resolution_overdue);
        r.first_response_at_ms = Some(r.created_at_ms + REPORT_SLA_FIRST_RESPONSE_MS + 1);
        r.closed_at_ms = Some(r.created_at_ms + REPORT_SLA_RESOLUTION_MS + 1);
        r.state = ReportState::Closed;
        let late = r.sla(now + 10_000_000);
        assert!(late.first_response_overdue);
        assert!(late.resolution_overdue);
        assert_eq!(
            late.first_response_ms,
            Some(REPORT_SLA_FIRST_RESPONSE_MS + 1)
        );
    }

    #[test]
    fn unit_frozen_context_flags_unavailable_sources() {
        let now = 1_000_000;
        let r = sample_report(now);
        let missing = r.context.unavailable_sources();
        assert_eq!(missing.len(), 2);
        assert!(
            missing
                .iter()
                .any(|(n, reason)| n == "inventory" && reason.contains("offline"))
        );
        assert!(missing.iter().any(|(n, _)| n == "combat_log"));
        let statuses = r.context.source_status();
        assert_eq!(statuses.len(), 6);
        assert!(matches!(statuses[1].state, SourceState::Unavailable { .. }));
    }

    #[test]
    fn unit_validation_and_timezone() {
        assert!(validate_note("", 64).is_err());
        assert!(validate_note("ok\nsecond line", 64).is_ok());
        assert!(validate_note(&"a".repeat(65), 64).is_err());
        assert!(validate_note("bad\u{0007}bell", 64).is_err());
        assert!(validate_timezone("UTC"));
        assert!(validate_timezone("Europe/Paris"));
        assert!(!validate_timezone(""));
        assert!(!validate_timezone("Mars/Phobos"));
        assert!(!validate_timezone("../etc/passwd"));
    }

    #[test]
    fn unit_economy_conservation_and_anomaly_link() {
        let ledger = EconomyLedger {
            accounts: vec![
                EconomyAccount {
                    player_id: "a".into(),
                    name: "A".into(),
                    balance: 100,
                    created_at_ms: 0,
                    last_tx_ms: 0,
                },
                EconomyAccount {
                    player_id: "b".into(),
                    name: "B".into(),
                    balance: 50,
                    created_at_ms: 0,
                    last_tx_ms: 0,
                },
            ],
            transfers: vec![EconomyTransfer {
                id: "t".into(),
                from_player_id: "a".into(),
                to_player_id: "b".into(),
                amount: 10,
                escrow_key: "k1".into(),
                kind: "sale".into(),
                ts_ms: 0,
                evidence_id: None,
            }],
            faucets: vec![EconomyFlowBucket {
                label: "grant".into(),
                amount: 150,
            }],
            sinks: vec![],
            item_mint_sink: vec![],
            anomalies: vec![EconomyAnomaly {
                anomaly_id: "anom".into(),
                kind: "spike".into(),
                player_id: "b".into(),
                player_name: "B".into(),
                severity: "high".into(),
                summary: "spike".into(),
                detected_at_ms: 0,
                evidence: sample_report(1_000_000).snapshot_evidence,
            }],
            cases: BTreeMap::new(),
        };
        let h = economy_health(&ledger, 10);
        assert!(h.conservation_ok);
        assert_eq!(h.total_supply, 150);
        assert!(h.anomalies[0].linked_case_id.is_none());

        // A duplicate escrow key fails conservation.
        let mut bad = ledger.clone();
        bad.transfers.push(EconomyTransfer {
            id: "t2".into(),
            from_player_id: "b".into(),
            to_player_id: "a".into(),
            amount: 1,
            escrow_key: "k1".into(),
            kind: "sale".into(),
            ts_ms: 0,
            evidence_id: None,
        });
        let h2 = economy_health(&bad, 10);
        assert!(!h2.conservation_ok);
        assert!(!h2.conservation_checks[1].ok);
    }

    #[test]
    fn unit_anticheat_grouping_and_unmask() {
        let ev = sample_report(1_000_000).snapshot_evidence;
        let violations = vec![
            AnticheatViolation {
                id: "v1".into(),
                server_id: "smp-main".into(),
                suspect_id: "p".into(),
                suspect_name: "P".into(),
                check: "reach".into(),
                detail: "d1".into(),
                ping_ms: 10,
                tps: 19.9,
                flagged_at_ms: 100,
                evidence: vec![ev.clone()],
            },
            AnticheatViolation {
                id: "v2".into(),
                server_id: "smp-main".into(),
                suspect_id: "p".into(),
                suspect_name: "P".into(),
                check: "reach".into(),
                detail: "d2".into(),
                ping_ms: 20,
                tps: 19.8,
                flagged_at_ms: 200,
                evidence: vec![ev.clone()],
            },
        ];
        let groups = build_anticheat_groups(&violations, &BTreeMap::new(), &HashMap::new());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].first_seen_ms, 100);
        assert_eq!(groups[0].last_seen_ms, 200);
        assert_eq!(groups[0].ping_ms, 20);
        assert_eq!(groups[0].revision, 1);
        assert_eq!(groups[0].group_key, "smp-main::p::reach");

        let mut other = violations[0].clone();
        other.id = "v3".into();
        other.server_id = "events".into();
        other.flagged_at_ms = 300;
        let mut mixed = violations.clone();
        mixed.push(other);
        let groups = build_anticheat_groups(&mixed, &BTreeMap::new(), &HashMap::new());
        assert_eq!(groups.len(), 2);
        let scoped = build_anticheat_groups_for_scope(
            &mixed,
            &BTreeMap::new(),
            &HashMap::new(),
            Some("events"),
        );
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].server_id, "events");
        assert_eq!(scoped[0].group_key, "events::p::reach");
        let full = unmask_ip_for("some-player", "203.0.113.•••");
        assert!(full.starts_with("203.0.113."));
        assert!(!full.contains('•'));
    }
}
