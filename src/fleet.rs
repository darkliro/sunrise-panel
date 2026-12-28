//! Outbound-only node agent enrollment, authenticated heartbeat ingestion and fleet health.

use serde::{Deserialize, Serialize};

use crate::rbac;
use crate::state::AppState;
use crate::store::{Store, constant_time_eq, now_ms};

pub const STALE_AFTER_MS: u64 = 30_000;
pub const MAX_UNITS_PER_HEARTBEAT: usize = 128;
pub const MAX_INSTANCES_PER_HEARTBEAT: usize = 128;
pub const HEARTBEAT_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemdUnitStatus {
    pub unit: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameInstance {
    pub server_id: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub cpu_pct: f64,
    #[serde(default)]
    pub rss_bytes: u64,
    #[serde(default)]
    pub online_players: Option<u32>,
    #[serde(default)]
    pub tps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeHeartbeat {
    pub node_id: String,
    #[serde(default)]
    pub sent_at_ms: u64,
    #[serde(default)]
    pub cpu_pct: f64,
    #[serde(default)]
    pub steal_pct: f64,
    #[serde(default)]
    pub ram_used_bytes: u64,
    #[serde(default)]
    pub ram_total_bytes: u64,
    #[serde(default)]
    pub swap_used_bytes: u64,
    #[serde(default)]
    pub swap_total_bytes: u64,
    #[serde(default)]
    pub disk_used_bytes: u64,
    #[serde(default)]
    pub disk_total_bytes: u64,
    #[serde(default)]
    pub disk_used_inodes: u64,
    #[serde(default)]
    pub disk_total_inodes: u64,
    #[serde(default)]
    pub nvme_util_pct: f64,
    #[serde(default)]
    pub load_1: f64,
    #[serde(default, alias = "network_rx_bytes_per_sec")]
    pub net_rx_bytes_per_sec: u64,
    #[serde(default, alias = "network_tx_bytes_per_sec")]
    pub net_tx_bytes_per_sec: u64,
    #[serde(default, alias = "units")]
    pub systemd_units: Vec<SystemdUnitStatus>,
    #[serde(default, alias = "instances")]
    pub game_instances: Vec<GameInstance>,
    #[serde(default)]
    pub agent_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAck {
    pub node_id: String,
    pub accepted_at_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl FleetError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

pub fn heartbeat_signature(secret: &str, body: &[u8]) -> String {
    rbac::sign_hex(secret.as_bytes(), body)
}

pub fn verify_ingest(
    store: &Store,
    node_id: &str,
    signature: Option<&str>,
    mtls_cn: Option<&str>,
    body: &[u8],
) -> Result<(NodeHeartbeat, u64), FleetError> {
    if body.len() > HEARTBEAT_MAX_BYTES {
        return Err(FleetError::new(
            413,
            "payload_too_large",
            "heartbeat payload exceeds 64 KiB cap",
        ));
    }
    let node_id = node_id.trim();
    if node_id.is_empty() || node_id.len() > 64 {
        return Err(FleetError::new(
            401,
            "unauthorized",
            "missing or invalid node identity",
        ));
    }
    let agent = store
        .get_node_agent(node_id)
        .ok_or_else(|| FleetError::new(401, "unauthorized", "unknown node agent; enroll first"))?;
    if agent.status == "revoked" {
        return Err(FleetError::new(
            403,
            "forbidden",
            "node agent certificate is revoked",
        ));
    }
    if let Some(sig) = signature.filter(|s| !s.trim().is_empty()) {
        let sig = sig.trim().strip_prefix("sha256=").unwrap_or(sig.trim());
        let expected = heartbeat_signature(&agent.secret, body);
        if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
            return Err(FleetError::new(
                401,
                "unauthorized",
                "invalid node heartbeat signature",
            ));
        }
    } else if !mtls_cn.is_some_and(|cn| cn.trim() == node_id) {
        return Err(FleetError::new(
            401,
            "unauthorized",
            "node heartbeat requires HMAC signature or verified mTLS identity",
        ));
    }
    let heartbeat: NodeHeartbeat = serde_json::from_slice(body)
        .map_err(|_| FleetError::new(400, "invalid_input", "malformed heartbeat payload"))?;
    if heartbeat.node_id != node_id {
        return Err(FleetError::new(
            400,
            "invalid_input",
            "heartbeat node_id does not match authenticated node",
        ));
    }
    validate_heartbeat(&heartbeat)?;
    Ok((heartbeat, now_ms()))
}

fn validate_heartbeat(hb: &NodeHeartbeat) -> Result<(), FleetError> {
    let bad_pct = |v: f64| !v.is_finite() || !(0.0..=100.0).contains(&v);
    if bad_pct(hb.cpu_pct)
        || bad_pct(hb.steal_pct)
        || bad_pct(hb.nvme_util_pct)
        || !hb.load_1.is_finite()
        || hb.load_1 < 0.0
    {
        return Err(FleetError::new(
            400,
            "invalid_input",
            "heartbeat metrics must be finite percentages in range",
        ));
    }
    if hb.systemd_units.len() > MAX_UNITS_PER_HEARTBEAT
        || hb.game_instances.len() > MAX_INSTANCES_PER_HEARTBEAT
    {
        return Err(FleetError::new(
            400,
            "cap_exceeded",
            "heartbeat units/instances exceed cap",
        ));
    }
    for u in &hb.systemd_units {
        if u.unit.is_empty()
            || u.unit.len() > 128
            || u.unit.chars().any(|c| c.is_control())
            || u.state.len() > 64
            || u.state.chars().any(|c| c.is_control())
        {
            return Err(FleetError::new(
                400,
                "invalid_input",
                "invalid systemd unit entry",
            ));
        }
    }
    for g in &hb.game_instances {
        if g.server_id.is_empty()
            || g.server_id.len() > 64
            || g.server_id.chars().any(|c| c.is_control())
            || !g.cpu_pct.is_finite()
            || !(0.0..=100.0).contains(&g.cpu_pct)
            || g.tps.is_some_and(|t| !t.is_finite() || t < 0.0)
        {
            return Err(FleetError::new(
                400,
                "invalid_input",
                "invalid game instance entry",
            ));
        }
    }
    Ok(())
}

pub fn ingest_heartbeat(
    store: &Store,
    node_id: &str,
    signature: Option<&str>,
    mtls_cn: Option<&str>,
    body: &[u8],
) -> Result<HeartbeatAck, FleetError> {
    let (hb, received_at_ms) = verify_ingest(store, node_id, signature, mtls_cn, body)?;
    let payload = serde_json::to_string(&hb)
        .map_err(|_| FleetError::new(500, "internal", "serialize heartbeat failed"))?;
    let last_seen_ms = if hb.sent_at_ms > 0 {
        hb.sent_at_ms.min(received_at_ms)
    } else {
        received_at_ms
    };
    store
        .put_node_heartbeat(&hb.node_id, &payload, received_at_ms, last_seen_ms)
        .map_err(|_| FleetError::new(500, "internal", "persist heartbeat failed"))?;
    Ok(HeartbeatAck {
        node_id: hb.node_id,
        accepted_at_ms: received_at_ms,
        last_seen_ms,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameInstanceAttribution {
    pub server_id: String,
    pub node_id: String,
    pub pid: Option<u32>,
    pub cpu_pct: f64,
    pub rss_bytes: u64,
    pub online_players: Option<u32>,
    pub tps: Option<f64>,
    pub attributed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeView {
    pub node_id: String,
    pub label: String,
    pub tailnet_ip: String,
    pub status: String,
    pub enrolled: bool,
    pub revoked: bool,
    pub stale: bool,
    pub age_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub actions_disabled: bool,
    pub stale_reason: Option<String>,
    pub cpu_pct: Option<f64>,
    pub steal_pct: Option<f64>,
    pub ram_used_bytes: Option<u64>,
    pub ram_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub disk_used_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
    pub disk_used_inodes: Option<u64>,
    pub disk_total_inodes: Option<u64>,
    pub nvme_util_pct: Option<f64>,
    pub load_1: Option<f64>,
    pub net_rx_bytes_per_sec: Option<u64>,
    pub net_tx_bytes_per_sec: Option<u64>,
    pub systemd_units: Vec<SystemdUnitStatus>,
    pub game_instances: Vec<GameInstanceAttribution>,
    pub snapshot_at_ms: Option<u64>,
}

pub fn fleet_views(state: &AppState, now: u64) -> Vec<FleetNodeView> {
    let agents = state.store.list_node_agents();
    let heartbeats = state.store.list_node_heartbeats();
    let mut node_ids: Vec<String> = state.nodes.iter().map(|n| n.node_id.clone()).collect();
    for a in &agents {
        if !node_ids.contains(&a.node_id) {
            node_ids.push(a.node_id.clone());
        }
    }
    for h in &heartbeats {
        if !node_ids.contains(&h.node_id) {
            node_ids.push(h.node_id.clone());
        }
    }
    let mut views = Vec::with_capacity(node_ids.len());
    for node_id in node_ids {
        let info = state.node(&node_id);
        let agent = agents.iter().find(|a| a.node_id == node_id);
        let stored = heartbeats.iter().find(|h| h.node_id == node_id);
        let hb: Option<NodeHeartbeat> =
            stored.and_then(|s| serde_json::from_str::<NodeHeartbeat>(&s.payload).ok());
        let revoked = agent.is_some_and(|a| a.status == "revoked");
        let enrolled = agent.is_some_and(|a| a.status == "active");
        let last_seen_ms = stored.map(|s| s.last_seen_ms);
        let age_ms = last_seen_ms.map(|ts| now.saturating_sub(ts));
        let stale = match (revoked, hb.as_ref(), age_ms) {
            (true, _, _) => true,
            (_, Some(_), Some(age)) => age > STALE_AFTER_MS,
            (_, Some(_), None) => true,
            (_, None, _) => info.is_some_and(|n| n.status == "online" || n.status == "degraded"),
        };
        let (status, stale_reason) = if revoked {
            ("revoked".to_string(), Some("revoked".to_string()))
        } else if hb.is_some() && stale {
            ("stale".to_string(), Some("node_unreachable".to_string()))
        } else if let Some(hb) = hb.as_ref() {
            let degraded = hb.cpu_pct >= 90.0
                || hb.steal_pct >= 20.0
                || (hb.ram_total_bytes > 0 && hb.ram_used_bytes * 100 / hb.ram_total_bytes >= 90)
                || (hb.disk_total_bytes > 0
                    && hb.disk_used_bytes * 100 / hb.disk_total_bytes >= 90)
                || hb.nvme_util_pct >= 95.0;
            (
                if degraded {
                    "degraded".to_string()
                } else {
                    "online".to_string()
                },
                None,
            )
        } else if enrolled {
            (
                "awaiting_enrollment".to_string(),
                Some("no_heartbeat".to_string()),
            )
        } else {
            (
                info.map(|n| n.status.clone())
                    .unwrap_or_else(|| "awaiting_enrollment".into()),
                Some("no_heartbeat".to_string()),
            )
        };
        let actions_disabled = stale || revoked || !enrolled;
        let mut instances = Vec::new();
        if let Some(hb) = &hb {
            for g in &hb.game_instances {
                let attributed = state
                    .server(&g.server_id)
                    .map(|s| s.node_id == node_id)
                    .unwrap_or(false);
                instances.push(GameInstanceAttribution {
                    server_id: g.server_id.clone(),
                    node_id: node_id.clone(),
                    pid: g.pid,
                    cpu_pct: g.cpu_pct,
                    rss_bytes: g.rss_bytes,
                    online_players: g.online_players,
                    tps: g.tps,
                    attributed,
                });
            }
        }
        views.push(FleetNodeView {
            node_id: node_id.clone(),
            label: info
                .map(|n| n.label.clone())
                .or_else(|| agent.map(|a| a.label.clone()))
                .unwrap_or_else(|| node_id.clone()),
            tailnet_ip: info
                .map(|n| n.tailnet_ip.clone())
                .unwrap_or_else(|| "-".into()),
            status,
            enrolled,
            revoked,
            stale,
            age_ms,
            last_seen_ms,
            actions_disabled,
            stale_reason,
            cpu_pct: hb.as_ref().map(|h| h.cpu_pct),
            steal_pct: hb.as_ref().map(|h| h.steal_pct),
            ram_used_bytes: hb.as_ref().map(|h| h.ram_used_bytes),
            ram_total_bytes: hb.as_ref().map(|h| h.ram_total_bytes),
            swap_used_bytes: hb.as_ref().map(|h| h.swap_used_bytes),
            swap_total_bytes: hb.as_ref().map(|h| h.swap_total_bytes),
            disk_used_bytes: hb.as_ref().map(|h| h.disk_used_bytes),
            disk_total_bytes: hb.as_ref().map(|h| h.disk_total_bytes),
            disk_used_inodes: hb.as_ref().map(|h| h.disk_used_inodes),
            disk_total_inodes: hb.as_ref().map(|h| h.disk_total_inodes),
            nvme_util_pct: hb.as_ref().map(|h| h.nvme_util_pct),
            load_1: hb.as_ref().map(|h| h.load_1),
            net_rx_bytes_per_sec: hb.as_ref().map(|h| h.net_rx_bytes_per_sec),
            net_tx_bytes_per_sec: hb.as_ref().map(|h| h.net_tx_bytes_per_sec),
            systemd_units: hb
                .as_ref()
                .map(|h| h.systemd_units.clone())
                .unwrap_or_default(),
            game_instances: instances,
            snapshot_at_ms: hb
                .as_ref()
                .and_then(|h| (h.sent_at_ms > 0).then_some(h.sent_at_ms)),
        });
    }
    views
}
