//! Shared read-only application state, bounded in-memory rings and fixtures.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::FailureLimiter;
use crate::catalog::CatalogClient;
use crate::config::Config;
use crate::doctor::{self, Incident, TimelineHint};
use crate::fleet::{
    self, FleetError, FleetNodeView, GameInstance, HeartbeatAck, NodeHeartbeat, SystemdUnitStatus,
    fleet_views,
};
use crate::host::{DiskForecast, HostCollector, HostSample, forecast_disk};
use crate::mutations::{MutationEngine, MutationError};
use crate::proxy::ProxyView;
use crate::rolling::RollingRestartRun;
use crate::store::{Store, now_ms};
use crate::supervisor::ProcessSupervisor;
use crate::wire::InventoryGrid;
use crate::world::{self, PlayerInfo, WorldCensus};

pub const MAX_METRIC_SAMPLES: usize = 720;
pub const MAX_HOST_SAMPLES: usize = 4320;
pub const MAX_SSE_CONNECTIONS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub label: String,
    pub status: String,
    pub note: String,
    pub tailnet_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub server_id: String,
    pub node_id: String,
    pub label: String,
    pub status: String,
    pub version: String,
    pub online_players: u32,
    pub max_players: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MetricSample {
    pub t_ms: u64,
    pub tps: f64,
    pub mspt: f64,
    pub rss_bytes: u64,
}

#[derive(Debug, Default)]
pub struct LogTail {
    pub offset: u64,
    pub partial: String,
}

pub struct Runtime {
    pub metrics: Mutex<HashMap<String, VecDeque<MetricSample>>>,
    pub host: Mutex<HashMap<String, Vec<HostSample>>>,
    pub log_cursors: Mutex<HashMap<String, u64>>,
    pub log_tails: Mutex<HashMap<String, LogTail>>,
}

pub struct AppState {
    pub cfg: Config,
    pub store: Arc<Store>,
    pub runtime: Runtime,
    pub nodes: Vec<NodeInfo>,
    pub servers: Mutex<Vec<ServerInfo>>,
    pub players: HashMap<String, Vec<PlayerInfo>>,
    pub censuses: HashMap<String, WorldCensus>,
    pub inventories: HashMap<(String, String), Vec<(String, InventoryGrid)>>,
    pub doctor: Vec<Incident>,
    pub started_at_ms: u64,
    pub build_hash: String,
    pub collector: HostCollector,
    pub sse_active: AtomicUsize,
    pub tick_seq: AtomicU64,
    pub mutations: Mutex<MutationEngine>,
    pub catalog: CatalogClient,
    pub auth_limiter: Mutex<FailureLimiter>,
    pub backup_locks: Mutex<HashSet<String>>,
    pub mutation_gate: Mutex<()>,
    pub supervisor: Arc<ProcessSupervisor>,
}

impl AppState {
    pub fn new(cfg: Config, build_hash: &str) -> Result<Arc<Self>, String> {
        cfg.validate()?;
        let db_path = Path::new(&cfg.data_dir).join("panel.sqlite");
        let store = Arc::new(Store::open(&db_path)?);
        let now = now_ms();
        let fixtures = cfg.fixtures;

        if fixtures && store.mark_seeded("fixtures_v1") {
            seed_fixtures(&store, now)?;
        }

        let nodes = if fixtures {
            vec![
                NodeInfo {
                    node_id: "pc-fixe".into(),
                    label: "pc-fixe (this host)".into(),
                    status: "online".into(),
                    note: "tailnet 100.64.0.10 · local fixture host".into(),
                    tailnet_ip: "100.64.0.10".into(),
                },
                NodeInfo {
                    node_id: "node-eu-1".into(),
                    label: "node-eu-1".into(),
                    status: "degraded".into(),
                    note: "tailnet 100.64.0.21 · disk I/O saturation".into(),
                    tailnet_ip: "100.64.0.21".into(),
                },
                NodeInfo {
                    node_id: "node-awaiting".into(),
                    label: "node-awaiting".into(),
                    status: "awaiting_enrollment".into(),
                    note: "no agent stream yet".into(),
                    tailnet_ip: "100.64.0.33".into(),
                },
            ]
        } else {
            vec![NodeInfo {
                node_id: "local".into(),
                label: "local host".into(),
                status: "online".into(),
                note: "procfs/statvfs collector".into(),
                tailnet_ip: "-".into(),
            }]
        };
        let mut servers = if fixtures {
            vec![
                ServerInfo {
                    server_id: "smp-main".into(),
                    node_id: "pc-fixe".into(),
                    label: "SMP Main".into(),
                    status: "running".into(),
                    version: "Paper 1.21.4".into(),
                    online_players: 2,
                    max_players: 60,
                },
                ServerInfo {
                    server_id: "events".into(),
                    node_id: "node-eu-1".into(),
                    label: "Events".into(),
                    status: "degraded".into(),
                    version: "Paper 1.21.4".into(),
                    online_players: 0,
                    max_players: 120,
                },
                ServerInfo {
                    server_id: "creative".into(),
                    node_id: "node-awaiting".into(),
                    label: "Creative".into(),
                    status: "awaiting enrollment".into(),
                    version: "Paper 1.21.4".into(),
                    online_players: 0,
                    max_players: 40,
                },
            ]
        } else {
            Vec::new()
        };
        for configured in &cfg.servers {
            if servers.iter().any(|s| s.server_id == configured.id) {
                continue;
            }
            let discovered_running =
                crate::server_api::discover_running_api(Path::new(&configured.dir))
                    .ok()
                    .flatten()
                    .is_some();
            servers.push(ServerInfo {
                server_id: configured.id.clone(),
                node_id: if fixtures {
                    "pc-fixe".into()
                } else {
                    "local".into()
                },
                label: configured.name.clone(),
                status: if discovered_running {
                    "running".into()
                } else {
                    "stopped".into()
                },
                version: "sunrise-server".into(),
                online_players: 0,
                max_players: 0,
            });
        }

        let collector = HostCollector::default();
        let runtime = Runtime {
            metrics: Mutex::new(HashMap::new()),
            host: Mutex::new(HashMap::new()),
            log_cursors: Mutex::new(HashMap::new()),
            log_tails: Mutex::new(HashMap::new()),
        };
        let catalog = if cfg.catalog_online {
            CatalogClient::new()
        } else {
            CatalogClient::offline()
        };
        let server_root = cfg
            .server_data_root
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new(&cfg.data_dir).join("server"));
        let supervisor = Arc::new(ProcessSupervisor::new(&cfg, server_root, store.clone()));
        let mut state = Arc::new(Self {
            cfg,
            store,
            runtime,
            nodes,
            servers: Mutex::new(servers),
            players: HashMap::new(),
            censuses: HashMap::new(),
            inventories: HashMap::new(),
            doctor: Vec::new(),
            started_at_ms: now,
            build_hash: build_hash.to_string(),
            collector,
            sse_active: AtomicUsize::new(0),
            tick_seq: AtomicU64::new(0),
            mutations: Mutex::new(MutationEngine::default()),
            catalog,
            auth_limiter: Mutex::new(FailureLimiter::new()),
            backup_locks: Mutex::new(HashSet::new()),
            mutation_gate: Mutex::new(()),
            supervisor,
        });

        // Seed runtime rings.
        {
            let mut host_map = state.runtime.host.lock().unwrap();
            if fixtures {
                let mut pc = Vec::with_capacity(MAX_HOST_SAMPLES);
                let total = 2u64 * 1024 * 1024 * 1024 * 1024;
                let base = state.collector.collect("pc-fixe", now);
                for i in 0..121u64 {
                    let age = (120 - i) * 60_000;
                    let t = now.saturating_sub(age);
                    let used = total * 620 / 1000 + (120 - i) * 3_600_000;
                    let mut s = base.clone();
                    s.node_id = "pc-fixe".into();
                    s.t_ms = t;
                    s.disk_used_bytes = used;
                    s.disk_total_bytes = total;
                    s.disk_used_inodes = 1_420_000 + i * 20;
                    s.disk_total_inodes = 10_000_000;
                    pc.push(s);
                }
                host_map.insert("pc-fixe".into(), pc);
                let total_eu = 1u64 << 40;
                let mut eu = Vec::with_capacity(121);
                for i in 0..121u64 {
                    let age = (120 - i) * 60_000;
                    eu.push(HostSample {
                        node_id: "node-eu-1".into(),
                        t_ms: now.saturating_sub(age),
                        cpu_pct: 74.0 + (i % 7) as f64,
                        steal_pct: 6.5 + (i % 3) as f64 * 0.4,
                        ram_used_bytes: 13_600_000_000,
                        ram_total_bytes: 16_000_000_000,
                        swap_used_bytes: 512_000_000,
                        swap_total_bytes: 2_000_000_000,
                        disk_used_bytes: total_eu * 845 / 1000,
                        disk_total_bytes: total_eu,
                        disk_used_inodes: 8_400_000,
                        disk_total_inodes: 20_000_000,
                        nvme_util_pct: 97.0,
                        load_1: 9.2,
                    });
                }
                host_map.insert("node-eu-1".into(), eu);
            } else {
                let sample = state.collector.collect("local", now);
                host_map.insert("local".into(), vec![sample]);
            }
        }
        {
            let mut metrics = state.runtime.metrics.lock().unwrap();
            if fixtures {
                let servers = state.servers();
                for s in &servers {
                    if s.node_id == "node-awaiting" {
                        continue;
                    }
                    let base_tps = if s.server_id == "smp-main" {
                        19.4
                    } else {
                        18.2
                    };
                    let base_mspt = if s.server_id == "smp-main" {
                        24.7
                    } else {
                        38.4
                    };
                    let mut dq = VecDeque::new();
                    for i in 0..60u64 {
                        let phase = i as f64;
                        let dip = if s.server_id == "smp-main" && (36..44).contains(&i) {
                            1.6
                        } else {
                            0.0
                        };
                        dq.push_back(MetricSample {
                            t_ms: now.saturating_sub((59 - i) * 5000),
                            tps: base_tps - (phase * 0.57).sin().abs() * 0.35 - dip,
                            mspt: base_mspt + (phase * 0.43).cos().abs() * 3.0 + dip * 8.0,
                            rss_bytes: (512 + (i % 9) * 3) * 1024 * 1024,
                        });
                    }
                    metrics.insert(s.server_id.clone(), dq);
                }
            }
        }
        {
            let mut players = HashMap::new();
            let mut censuses = HashMap::new();
            let mut inventories = HashMap::new();
            if fixtures {
                let servers = state.servers();
                for s in &servers {
                    if s.server_id == "creative" {
                        continue;
                    }
                    let list = world::fixture_players(&s.server_id, now);
                    for p in &list {
                        inventories.insert(
                            (s.server_id.clone(), p.player_id.clone()),
                            world::fixture_inventories(&s.server_id, &p.player_id, now),
                        );
                    }
                    players.insert(s.server_id.clone(), list);
                    censuses.insert(
                        s.server_id.clone(),
                        world::fixture_census(&s.server_id, now),
                    );
                }
            }
            {
                let this = Arc::get_mut(&mut state).expect("unique state during construction");
                this.players = players;
                this.censuses = censuses;
                this.inventories = inventories;
            }
            let hints: Vec<TimelineHint> = state
                .store
                .list_audit(100, None)
                .into_iter()
                .map(|a| TimelineHint {
                    ts_ms: a.ts_ms,
                    label: a.summary,
                    kind: a.action_kind,
                })
                .collect();
            let mut incidents = if fixtures {
                doctor::fixture_incidents(now)
            } else {
                Vec::new()
            };
            if let Some(dir) = &state.cfg.crash_dir {
                incidents.extend(doctor::scan_crash_dir(Path::new(dir), &hints));
            }
            if let Some(this) = Arc::get_mut(&mut state) {
                this.doctor = incidents;
            }
        }
        {
            let mut engine = state.mutations.lock().unwrap_or_else(|p| p.into_inner());
            let server_root = state
                .cfg
                .server_data_root
                .as_ref()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| Path::new(&state.cfg.data_dir).join("server"));
            let config_root = state
                .cfg
                .config_root
                .as_ref()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| server_root.join("config"));
            let _ = std::fs::create_dir_all(&server_root);
            let _ = std::fs::create_dir_all(&config_root);
            engine.configure_panel_data_dir(std::path::PathBuf::from(&state.cfg.data_dir));
            engine.configure_roots(server_root, config_root);
            let mut server_dirs = HashMap::new();
            for configured in &state.cfg.servers {
                let dir = std::fs::canonicalize(&configured.dir)
                    .unwrap_or_else(|_| std::path::PathBuf::from(&configured.dir));
                server_dirs.insert(configured.id.clone(), dir);
            }
            engine.configure_server_dirs(server_dirs);
            engine.configure_supervisor(state.supervisor.clone());
            engine.configure_catalog(state.catalog.clone());
            let mut rp_hosts: Vec<String> = Vec::new();
            for h in state
                .cfg
                .resourcepack_external_hosts
                .iter()
                .chain(state.cfg.external_link_hosts.iter())
            {
                let h = h.trim().to_ascii_lowercase();
                if !h.is_empty() && !rp_hosts.contains(&h) {
                    rp_hosts.push(h);
                }
            }
            engine.configure_resourcepacks(
                &state.cfg.public_origin,
                state.cfg.resourcepack_external_fetch,
                &rp_hosts,
            );
            for server in state.servers() {
                engine.set_datapack_runtime(&server.server_id, server.status == "running", false);
            }
            let catalog_path = state
                .cfg
                .plugin_catalog_path
                .as_ref()
                .map(std::path::PathBuf::from);
            engine.set_mod_catalog_path(catalog_path);
            engine.load_persisted_e1d(&state.store);
            if fixtures {
                engine.seed_e1d_fixtures(&state.store, now);
                engine.seed_e1e_fixtures(&state.store, now);
            }
            for ((server_id, _player), list) in &state.inventories {
                for (_, grid) in list {
                    let slots = grid.slots.iter().map(|s| s.item.clone()).collect();
                    engine.seed_container(
                        server_id,
                        &grid.container,
                        grid.revision,
                        grid.capacity,
                        slots,
                    );
                }
            }
        }
        if fixtures && state.store.mark_seeded("fixtures_e1d_nodes_v1") {
            seed_node_fixtures(&state, now);
        }
        Ok(state)
    }

    pub fn enroll_node(&self, node_id: &str, label: &str) -> Result<(String, String), String> {
        let (record, secret) = self.store.enroll_node_agent(node_id, label)?;
        let _ = self.store.append_audit(
            "system:node-agent",
            "node.enroll",
            &format!("node agent {} enrolled", record.node_id),
            Some(&format!("node:{}", record.node_id)),
            None,
            None,
            &serde_json::json!({ "node_id": record.node_id, "label": record.label }).to_string(),
        );
        Ok((record.node_id, secret))
    }

    pub fn revoke_node(&self, node_id: &str) -> bool {
        let revoked = self.store.revoke_node_agent(node_id);
        if revoked {
            let _ = self.store.append_audit(
                "system:node-agent",
                "node.revoke",
                &format!("node agent {node_id} revoked"),
                Some(&format!("node:{node_id}")),
                None,
                None,
                &serde_json::json!({ "node_id": node_id, "status": "revoked" }).to_string(),
            );
        }
        revoked
    }

    pub fn ingest_heartbeat(
        &self,
        node_id: &str,
        signature: Option<&str>,
        body: &[u8],
    ) -> Result<HeartbeatAck, FleetError> {
        let ack = fleet::ingest_heartbeat(&self.store, node_id, signature, body)?;
        if let Some(stored) = self.store.get_node_heartbeat(&ack.node_id)
            && let Ok(hb) = serde_json::from_str::<NodeHeartbeat>(&stored.payload)
        {
            self.apply_heartbeat_runtime(&hb, ack.last_seen_ms);
        }
        Ok(ack)
    }

    pub fn apply_heartbeat_runtime(&self, hb: &NodeHeartbeat, t_ms: u64) {
        if let Ok(mut map) = self.runtime.host.lock() {
            let entry = map.entry(hb.node_id.clone()).or_default();
            entry.push(HostSample {
                node_id: hb.node_id.clone(),
                t_ms,
                cpu_pct: hb.cpu_pct,
                steal_pct: hb.steal_pct,
                ram_used_bytes: hb.ram_used_bytes,
                ram_total_bytes: hb.ram_total_bytes,
                swap_used_bytes: hb.swap_used_bytes,
                swap_total_bytes: hb.swap_total_bytes,
                disk_used_bytes: hb.disk_used_bytes,
                disk_total_bytes: hb.disk_total_bytes,
                disk_used_inodes: hb.disk_used_inodes,
                disk_total_inodes: hb.disk_total_inodes,
                nvme_util_pct: hb.nvme_util_pct,
                load_1: hb.load_1,
            });
            if entry.len() > MAX_HOST_SAMPLES {
                let excess = entry.len() - MAX_HOST_SAMPLES;
                entry.drain(0..excess);
            }
        }
    }

    pub fn fleet_nodes(&self) -> Vec<FleetNodeView> {
        fleet_views(self, now_ms())
    }

    pub fn fleet_node(&self, node_id: &str) -> Option<FleetNodeView> {
        fleet_views(self, now_ms())
            .into_iter()
            .find(|n| n.node_id == node_id)
    }

    pub fn proxy_views(&self) -> Vec<ProxyView> {
        let now = now_ms();
        let fleet = fleet_views(self, now);
        let mut views = {
            let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
            guard.proxy_views(now)
        };
        for view in &mut views {
            if let Some(node_id) = &view.state.node_id
                && let Some(node) = fleet.iter().find(|n| n.node_id == *node_id)
                && (node.stale || node.revoked)
            {
                view.stale = true;
                view.actions_disabled = true;
                view.stale_reason = node.stale_reason.clone();
            }
        }
        views
    }

    pub fn proxy_view(&self, proxy_id: &str) -> Option<ProxyView> {
        self.proxy_views()
            .into_iter()
            .find(|p| p.state.proxy_id == proxy_id)
    }

    pub fn rolling_runs(&self) -> Vec<RollingRestartRun> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.rolling_runs()
    }

    pub fn rolling_run(&self, run_id: &str) -> Option<RollingRestartRun> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.rolling_run(run_id)
    }

    pub fn mods_view(&self, server_id: &str) -> crate::mods::ServerModsView {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.mods_view(server_id)
    }

    pub fn catalog_entries(&self) -> Vec<crate::mods::CatalogEntryView> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.catalog_entries()
    }

    pub fn global_installed_mods(&self) -> Vec<(String, crate::mods::ModRecord)> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.global_installed_mods()
    }

    pub fn latest_mod_rollout(&self) -> Option<crate::mods::RolloutRecord> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.latest_mod_rollout()
    }

    pub fn set_mod_probe_failure(&self, server_id: &str, fail: bool) {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.set_mod_probe_failure(server_id, fail);
    }

    pub fn report_applied_mods(&self, server_id: &str, reported: &[String]) -> bool {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.report_mods_applied(server_id, reported)
    }

    pub fn set_mod_catalog_path(&self, path: Option<&str>) {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.set_mod_catalog_path(path.map(std::path::PathBuf::from));
    }

    pub fn datapacks_view(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<crate::datapacks::WorldDatapacksView, crate::datapacks::DatapacksError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.datapacks_view(server_id, world_id)
    }

    pub fn datapack_worlds(&self, server_id: &str) -> Vec<String> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.datapack_worlds(server_id)
    }

    pub fn set_datapack_runtime(&self, server_id: &str, running: bool, hot_reload: bool) {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.set_datapack_runtime(server_id, running, hot_reload);
    }

    pub fn resourcepacks_view(
        &self,
        server_id: &str,
    ) -> Result<crate::resourcepacks::ResourcepacksView, crate::resourcepacks::ResourcepacksError>
    {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.resourcepacks_view(server_id)
    }

    pub fn resourcepacks_download(
        &self,
        server_id: &str,
        version_id: &str,
    ) -> Result<
        (crate::resourcepacks::ResourcePackVersion, Vec<u8>),
        crate::resourcepacks::ResourcepacksError,
    > {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.resourcepacks_download(server_id, version_id)
    }

    pub fn resourcepack_find_server(
        &self,
        version_id: &str,
    ) -> Result<Option<String>, crate::resourcepacks::ResourcepacksError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.resourcepack_find_server(version_id)
    }

    pub fn preview_resourcepack_properties(
        &self,
        server_id: &str,
        patch: &crate::resourcepacks::ServerPropertiesPatch,
        base_sha256: &str,
    ) -> Result<crate::resourcepacks::PropertiesPreview, crate::resourcepacks::ResourcepacksError>
    {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.preview_resourcepack_properties(server_id, patch, base_sha256)
    }

    pub fn set_rolling_probe(&self, server_id: &str, reason: Option<&str>) {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.set_rolling_probe(server_id, reason);
    }

    pub fn advance_rolling_run(&self, run_id: &str) -> Result<RollingRestartRun, MutationError> {
        let mut guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        let mut engine = std::mem::take(&mut *guard);
        let res = engine.advance_rolling_run(&self.store, run_id, now_ms());
        *guard = engine;
        res
    }

    pub fn advance_rolling_runs(&self) -> Vec<RollingRestartRun> {
        let run_ids: Vec<String> = self
            .rolling_runs()
            .into_iter()
            .filter(|r| r.status == "running")
            .map(|r| r.run_id)
            .collect();
        let mut out = Vec::new();
        for id in run_ids {
            if let Ok(run) = self.advance_rolling_run(&id) {
                out.push(run);
            }
        }
        out
    }

    pub fn servers(&self) -> Vec<ServerInfo> {
        self.servers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn server(&self, id: &str) -> Option<ServerInfo> {
        self.servers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|s| s.server_id == id)
            .cloned()
    }

    fn update_server_live(
        &self,
        id: &str,
        status: &str,
        online_players: Option<u32>,
        max_players: Option<u32>,
        version: Option<&str>,
    ) {
        let mut servers = self.servers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(server) = servers.iter_mut().find(|s| s.server_id == id) {
            server.status = status.to_string();
            if let Some(v) = online_players {
                server.online_players = v;
            }
            if let Some(v) = max_players {
                server.max_players = v;
            }
            if let Some(v) = version {
                server.version = format!("sunrise-server {v}");
            }
        }
    }

    pub fn configured_server(&self, id: &str) -> Option<&crate::config::ServerConfig> {
        self.cfg.servers.iter().find(|s| s.id == id)
    }

    pub fn server_dir(&self, id: &str) -> std::path::PathBuf {
        if let Some(configured) = self.configured_server(id) {
            return std::path::PathBuf::from(&configured.dir);
        }
        self.server_data_root().join(id)
    }

    /// Query live status/infos from the configured or auto-discovered
    /// `sunrise-server` API without ever exposing its bearer token.
    pub fn live_server_status(&self, id: &str) -> Result<serde_json::Value, String> {
        self.supervisor.live_status(id)
    }

    pub fn server_config_root(&self, id: &str) -> std::path::PathBuf {
        if let Some(configured) = self.configured_server(id) {
            return std::path::PathBuf::from(&configured.dir);
        }
        self.config_root()
    }

    pub fn node(&self, id: &str) -> Option<&NodeInfo> {
        self.nodes.iter().find(|n| n.node_id == id)
    }

    pub fn latest_host(&self, node_id: &str) -> Option<HostSample> {
        self.runtime.host.lock().ok()?.get(node_id)?.last().cloned()
    }

    pub fn host_samples(&self, node_id: &str) -> Vec<HostSample> {
        self.runtime
            .host
            .lock()
            .ok()
            .and_then(|m| m.get(node_id).cloned())
            .unwrap_or_default()
    }

    pub fn host_forecast(&self, node_id: &str) -> DiskForecast {
        let samples: Vec<(u64, u64, u64)> = self
            .host_samples(node_id)
            .iter()
            .map(|s| (s.t_ms, s.disk_used_bytes, s.disk_total_bytes))
            .collect();
        forecast_disk(&samples, now_ms())
    }

    pub fn metrics_series(&self, server_id: &str) -> Vec<MetricSample> {
        self.runtime
            .metrics
            .lock()
            .ok()
            .and_then(|m| m.get(server_id).map(|d| d.iter().copied().collect()))
            .unwrap_or_default()
    }

    pub fn latest_metric(&self, server_id: &str) -> Option<MetricSample> {
        self.runtime
            .metrics
            .lock()
            .ok()?
            .get(server_id)?
            .back()
            .copied()
    }

    /// One bounded background tick: refresh host metrics, fixture metrics/logs.
    pub fn reports(&self) -> Vec<crate::e1e::ReportRecord> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .report_records()
    }

    pub fn report(&self, report_id: &str) -> Option<crate::e1e::ReportRecord> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .report_record(report_id)
    }

    pub fn anticheat_groups(&self) -> Vec<crate::e1e::AnticheatGroup> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .anticheat_groups()
    }

    pub fn anticheat_groups_for_servers(
        &self,
        allowed: &[String],
    ) -> Vec<crate::e1e::AnticheatGroup> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .anticheat_groups_for_servers(allowed)
    }

    pub fn economy_health(&self, now: u64) -> crate::e1e::EconomyHealthView {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .economy_health_view(now)
    }

    pub fn economy_case(&self, case_id: &str) -> Option<crate::e1e::EconomyCase> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .economy_case(case_id)
    }

    pub fn revision_for(&self, key: &str) -> u64 {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .aggregate_revision(key)
    }

    pub fn lifecycle_revision(&self, server_id: &str) -> u64 {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .lifecycle_state(server_id)
            .map(|s| s.revision)
            .unwrap_or(1)
    }

    pub fn server_properties_view(
        &self,
        server_id: &str,
    ) -> Result<serde_json::Value, crate::resourcepacks::ResourcepacksError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.server_properties_view(server_id)
    }

    pub fn preview_server_properties(
        &self,
        server_id: &str,
        content: Option<&str>,
        updates: &std::collections::BTreeMap<String, Option<String>>,
        base_sha256: &str,
    ) -> Result<serde_json::Value, MutationError> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        guard.preview_server_properties(server_id, content, updates, base_sha256)
    }

    pub fn backups(&self) -> Vec<crate::mutations::BackupRecord> {
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        let mut rows: Vec<_> = guard.backups().cloned().collect();
        rows.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then(a.backup_id.cmp(&b.backup_id))
        });
        rows
    }

    pub fn staff_ops(&self, now: u64) -> crate::e1e::StaffOpsView {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .staff_ops(now)
    }

    pub fn appeals(&self) -> Vec<crate::e1e::AppealRecord> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .appeals()
    }

    pub fn liveops_schedules(&self) -> Vec<crate::e1e::LiveOpsRecord> {
        self.mutations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .liveops_schedules()
    }

    pub fn player360(
        &self,
        server_id: &str,
        player_id: &str,
        allow_unmasked_ip: bool,
    ) -> Option<crate::e1e::Player360View> {
        let players = self.players.get(server_id)?;
        let player = players.iter().find(|p| p.player_id == player_id)?;
        let guard = self.mutations.lock().unwrap_or_else(|p| p.into_inner());
        Some(guard.player360(&self.store, server_id, player, allow_unmasked_ip))
    }

    pub fn has_unmask_permission(
        &self,
        principal: &crate::auth::Principal,
        server_id: &str,
    ) -> bool {
        let target = crate::rbac::TargetScope::Server {
            server_id: server_id.to_string(),
            node_id: self.server(server_id).map(|s| s.node_id.clone()),
        };
        crate::rbac::authorize(
            &principal.grants,
            crate::rbac::Permission::PanelIpUnmask,
            &target,
        )
        .is_ok()
    }

    /// Poll every configured live `sunrise-server` control API (or fall back
    /// to `<dir>/logs/latest.log` and `server.properties`/procfs) so metrics,
    /// player counts, status and console logs stay fed for both spawned and
    /// auto-discovered servers.
    pub fn poll_live_servers(&self) {
        if self.cfg.fixtures {
            return;
        }
        let targets: Vec<(String, std::path::PathBuf)> = self
            .cfg
            .servers
            .iter()
            .map(|s| (s.id.clone(), std::path::PathBuf::from(&s.dir)))
            .collect();
        let now = now_ms();
        for (id, dir) in targets {
            if !self.supervisor.is_running(&id) {
                self.update_server_live(&id, "stopped", Some(0), None, None);
                continue;
            }
            let client = self
                .supervisor
                .api_client(&id)
                .ok()
                .map(|c| c.with_limits(Duration::from_millis(1200), 512 * 1024));
            if let Some(client) = &client
                && let Ok(value) = client.status()
                && let Some(live) = crate::server_api::parse_live_status(&value)
            {
                let max_players = if live.max_players > 0 {
                    live.max_players
                } else {
                    crate::server_api::read_server_properties_max_players(&dir).unwrap_or(0)
                };
                let rss_bytes = live.rss_bytes.or_else(|| {
                    live.engine_pid
                        .and_then(crate::server_api::read_proc_rss_bytes)
                });
                let status = live.phase.as_str();
                self.update_server_live(
                    &id,
                    status,
                    Some(live.online_players),
                    Some(max_players),
                    live.version.as_deref(),
                );
                self.push_live_metric(&id, now, live.tps, live.mspt, rss_bytes);
            }
            self.poll_live_logs(&id, &dir, client.as_ref());
        }
    }

    /// Pull new log lines for one server right now (used by the console page
    /// and SSE stream before the next background tick).
    pub fn sync_live_logs(&self, server_id: &str) {
        if self.cfg.fixtures {
            return;
        }
        let Some(configured) = self.configured_server(server_id) else {
            return;
        };
        let dir = std::path::PathBuf::from(&configured.dir);
        let client = if self.supervisor.is_running(server_id) {
            self.supervisor
                .api_client(server_id)
                .ok()
                .map(|c| c.with_limits(Duration::from_millis(1200), 512 * 1024))
        } else {
            None
        };
        self.poll_live_logs(server_id, &dir, client.as_ref());
    }

    fn push_live_metric(
        &self,
        server_id: &str,
        now: u64,
        tps: Option<f64>,
        mspt: Option<f64>,
        rss_bytes: Option<u64>,
    ) {
        if tps.is_none() && mspt.is_none() && rss_bytes.is_none() {
            return;
        }
        let mut map = self
            .runtime
            .metrics
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dq = map.entry(server_id.to_string()).or_default();
        let last = dq.back().copied();
        dq.push_back(MetricSample {
            t_ms: now,
            tps: tps.or(last.map(|m| m.tps)).unwrap_or(0.0),
            mspt: mspt.or(last.map(|m| m.mspt)).unwrap_or(0.0),
            rss_bytes: rss_bytes.or(last.map(|m| m.rss_bytes)).unwrap_or(0),
        });
        if dq.len() > MAX_METRIC_SAMPLES {
            let excess = dq.len() - MAX_METRIC_SAMPLES;
            dq.drain(0..excess);
        }
    }

    fn append_live_log_line(&self, server_id: &str, line: &str) {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            return;
        }
        let upper = line.to_ascii_uppercase();
        let level = if upper.contains("ERROR") || upper.contains("FATAL") {
            "error"
        } else if upper.contains("WARN") {
            "warn"
        } else {
            "info"
        };
        self.store
            .append_log(server_id, level, "sunrise-server", line);
    }

    fn poll_live_logs(
        &self,
        server_id: &str,
        server_dir: &Path,
        client: Option<&crate::server_api::LoopbackClient>,
    ) {
        if let Some(client) = client {
            let cursor = self
                .runtime
                .log_cursors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(server_id)
                .copied()
                .unwrap_or(0);
            if let Ok(value) = client.logs_since(cursor) {
                let next = value.get("next").and_then(Value::as_u64).unwrap_or(cursor);
                let lines: Vec<String> = value
                    .get("lines")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let skip = if cursor == 0 && lines.len() > 300 {
                    lines.len() - 300
                } else {
                    0
                };
                for line in &lines[skip..] {
                    self.append_live_log_line(server_id, line);
                }
                self.runtime
                    .log_cursors
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(server_id.to_string(), next);
                return;
            }
        }
        self.tail_latest_log(server_id, server_dir);
    }

    fn tail_latest_log(&self, server_id: &str, server_dir: &Path) {
        if !server_dir.is_absolute()
            || crate::config::reject_symlink_components(server_dir).is_err()
        {
            return;
        }
        let Ok(dir_canon) = std::fs::canonicalize(server_dir) else {
            return;
        };
        let path = dir_canon.join("logs").join("latest.log");
        if crate::config::reject_symlink_components(&path).is_err() {
            return;
        }
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            return;
        };
        if md.file_type().is_symlink() || !md.is_file() || md.len() > 4 * 1024 * 1024 {
            return;
        }
        let Ok(canon) = std::fs::canonicalize(&path) else {
            return;
        };
        if !canon.starts_with(&dir_canon) {
            return;
        }
        let Ok(bytes) = std::fs::read(&canon) else {
            return;
        };
        let len = bytes.len() as u64;
        let (lines, first) = {
            let mut map = self
                .runtime
                .log_tails
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let tail = map.entry(server_id.to_string()).or_default();
            if len < tail.offset {
                tail.offset = 0;
                tail.partial.clear();
            }
            let first = tail.offset == 0;
            let start = tail.offset as usize;
            if start < bytes.len() {
                tail.partial
                    .push_str(&String::from_utf8_lossy(&bytes[start..]));
            }
            tail.offset = len;
            let mut lines = Vec::new();
            while let Some(pos) = tail.partial.find('\n') {
                let line = tail.partial[..pos].trim_end_matches('\r').to_string();
                tail.partial.drain(..=pos);
                lines.push(line);
            }
            (lines, first)
        };
        let skip = if first && lines.len() > 300 {
            lines.len() - 300
        } else {
            0
        };
        for line in &lines[skip..] {
            self.append_live_log_line(server_id, line);
        }
    }

    pub fn background_tick(&self) {
        let now = now_ms();
        let seq = self.tick_seq.fetch_add(1, Ordering::Relaxed);
        self.supervisor.refresh_all();
        self.poll_live_servers();
        let _ = self.advance_rolling_runs();
        let host_targets: Vec<(String, bool)> = self
            .nodes
            .iter()
            .map(|n| (n.node_id.clone(), n.status == "online"))
            .collect();
        if let Ok(mut map) = self.runtime.host.lock() {
            for (node_id, online) in &host_targets {
                if !online {
                    continue;
                }
                let sample = if node_id == "node-eu-1" {
                    let mut s = map
                        .get(node_id)
                        .and_then(|v| v.last())
                        .cloned()
                        .unwrap_or_default();
                    s.node_id = node_id.clone();
                    s.t_ms = now;
                    if let Some(last) = map.get(node_id).and_then(|v| v.last()) {
                        s.cpu_pct = (last.cpu_pct + 1.7).min(98.0);
                        s.nvme_util_pct = (last.nvme_util_pct + 0.5).min(100.0);
                        s.disk_used_bytes = last.disk_used_bytes + 3_600_000;
                    }
                    s
                } else {
                    self.collector.collect(node_id, now)
                };
                let entry = map.entry(node_id.clone()).or_default();
                if let Some(last) = entry.last_mut()
                    && last.disk_total_bytes == 0
                {
                    last.disk_total_bytes = sample.disk_total_bytes;
                }
                entry.push(sample);
                if entry.len() > MAX_HOST_SAMPLES {
                    let excess = entry.len() - MAX_HOST_SAMPLES;
                    entry.drain(0..excess);
                }
            }
        }
        if self.cfg.fixtures {
            if let Ok(mut map) = self.runtime.metrics.lock() {
                let servers = self.servers();
                for s in &servers {
                    if s.node_id == "node-awaiting" {
                        continue;
                    }
                    let dq = map.entry(s.server_id.clone()).or_default();
                    let last = dq.back().copied().unwrap_or(MetricSample {
                        t_ms: now,
                        tps: 19.4,
                        mspt: 24.7,
                        rss_bytes: 512 * 1024 * 1024,
                    });
                    let wave = ((seq + s.server_id.len() as u64) % 21) as f64 / 10.0;
                    let tps = (last.tps + (wave - 1.0) * 0.08).clamp(16.2, 20.0);
                    let mspt = (last.mspt + (1.0 - wave) * 0.5).clamp(18.0, 55.0);
                    dq.push_back(MetricSample {
                        t_ms: now,
                        tps,
                        mspt,
                        rss_bytes: ((last.rss_bytes as i64 + ((seq % 3) as i64 - 1) * 512 * 1024)
                            .max(0)) as u64,
                    });
                    if dq.len() > MAX_METRIC_SAMPLES {
                        let excess = dq.len() - MAX_METRIC_SAMPLES;
                        dq.drain(0..excess);
                    }
                }
            }
            let msg = match seq % 6 {
                0 => format!("[Server thread/INFO]: Elyra joined the game (tick {seq})"),
                1 => format!("[Async Chat Thread]: <Elyra> lag spike near spawn? ({seq})"),
                2 => format!("[Server thread/INFO]: Saved chunk 3,-2 with 1412 entities ({seq})"),
                3 => format!("[Server thread/WARN]: Can't keep up! Running 214ms behind ({seq})"),
                4 => format!("[Server thread/INFO]: Spark sampler captured tick window ({seq})"),
                _ => format!("[Server thread/INFO]: Keep-alive heartbeat ok ({seq})"),
            };
            let level = if msg.contains("WARN") { "warn" } else { "info" };
            self.store.append_log("smp-main", level, "console", &msg);
        }
    }

    pub fn nodes_for_server(&self, server_id: &str) -> Vec<&NodeInfo> {
        self.server(server_id)
            .and_then(|s| self.node(&s.node_id))
            .into_iter()
            .collect()
    }
}

fn seed_node_fixtures(state: &AppState, now: u64) {
    for (node_id, label, unit, server_id, players, tps) in [
        (
            "pc-fixe",
            "pc-fixe (this host)",
            "sunrise-smp.service",
            "smp-main",
            2u32,
            19.4f64,
        ),
        (
            "node-eu-1",
            "node-eu-1",
            "sunrise-events.service",
            "events",
            0u32,
            18.2f64,
        ),
    ] {
        let secret = state
            .store
            .enroll_node_agent(node_id, label)
            .map(|(_, s)| s)
            .unwrap_or_else(|_| "fixture-secret".into());
        let _ = secret;
        let Some(sample) = state.latest_host(node_id) else {
            continue;
        };
        let hb = NodeHeartbeat {
            node_id: node_id.to_string(),
            sent_at_ms: now,
            cpu_pct: sample.cpu_pct,
            steal_pct: sample.steal_pct,
            ram_used_bytes: sample.ram_used_bytes,
            ram_total_bytes: sample.ram_total_bytes,
            swap_used_bytes: sample.swap_used_bytes,
            swap_total_bytes: sample.swap_total_bytes,
            disk_used_bytes: sample.disk_used_bytes,
            disk_total_bytes: sample.disk_total_bytes,
            disk_used_inodes: sample.disk_used_inodes,
            disk_total_inodes: sample.disk_total_inodes,
            nvme_util_pct: sample.nvme_util_pct,
            load_1: sample.load_1,
            net_rx_bytes_per_sec: if node_id == "pc-fixe" {
                2_400_000
            } else {
                1_100_000
            },
            net_tx_bytes_per_sec: if node_id == "pc-fixe" {
                1_800_000
            } else {
                900_000
            },
            systemd_units: vec![
                SystemdUnitStatus {
                    unit: "sunrise-node-agent.service".into(),
                    active: true,
                    state: "active".into(),
                },
                SystemdUnitStatus {
                    unit: unit.into(),
                    active: node_id != "node-eu-1",
                    state: if node_id != "node-eu-1" {
                        "active".into()
                    } else {
                        "degraded".into()
                    },
                },
            ],
            game_instances: vec![GameInstance {
                server_id: server_id.into(),
                pid: Some(if node_id == "pc-fixe" { 1841 } else { 2204 }),
                cpu_pct: if node_id == "pc-fixe" { 38.5 } else { 71.2 },
                rss_bytes: if node_id == "pc-fixe" {
                    512 * 1024 * 1024
                } else {
                    768 * 1024 * 1024
                },
                online_players: Some(players),
                tps: Some(tps),
            }],
            agent_version: Some(crate::VERSION.into()),
        };
        if let Ok(payload) = serde_json::to_string(&hb) {
            let _ = state.store.put_node_heartbeat(node_id, &payload, now, now);
        }
    }
}

fn seed_fixtures(store: &Store, now: u64) -> Result<(), String> {
    let now_s = now;
    // Panels
    for panel in world::fixture_panels("smp-main", now_s) {
        let json = serde_json::to_string(&panel).map_err(|e| e.to_string())?;
        store.upsert_snapshot(
            &panel.panel_id,
            &panel.plugin_id,
            Some("pc-fixe"),
            Some("smp-main"),
            &json,
        )?;
    }
    // Logs
    let seed_lines = [
        (
            "info",
            "[Server thread/INFO]: Starting minecraft server version 1.21.4",
        ),
        ("info", "[Server thread/INFO]: Loading properties"),
        ("info", "[Server thread/INFO]: Preparing level \"world\""),
        (
            "info",
            "[Server thread/INFO]: Done (4.281s)! For help, type \"help\"",
        ),
        ("info", "[Server thread/INFO]: Elyra joined the game"),
        ("info", "[Server thread/INFO]: Kestrel left the game"),
        (
            "warn",
            "[Server thread/WARN]: Can't keep up! Is the server overloaded? Running 214ms behind",
        ),
        (
            "info",
            "[Backup thread/INFO]: Backup snapshot backup-2026-12-28-1431 started",
        ),
        (
            "warn",
            "[Server thread/WARN]: Watchdog observed main thread stall 198ms",
        ),
        (
            "info",
            "[Server thread/INFO]: Backup snapshot completed (2.1 GiB, sha256 verified)",
        ),
    ];
    for (level, msg) in seed_lines {
        store.append_log("smp-main", level, "console", msg);
    }
    store.append_log(
        "events",
        "info",
        "console",
        "[Server thread/INFO]: Events server ready",
    );
    // Audit hash chain, oldest first.
    type FixtureEvent<'a> = (u64, &'a str, &'a str, &'a str, Option<&'a str>, &'a str);
    let events: Vec<FixtureEvent<'_>> = vec![
        (
            4 * 3600 * 1000,
            "system:node-agent",
            "backup.create",
            "Backup snapshot completed (2.1 GiB)",
            Some("server:smp-main"),
            r#"{"backup_id":"b-20261228-1041","sha256":"8c2f0b7a5b8ce4b1c0e4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2"}"#,
        ),
        (
            3 * 3600 * 1000,
            "system:deploy",
            "deploy.plugin",
            "sunrise-spark v0.2.0 deployed to smp-main",
            Some("server:smp-main"),
            r#"{"plugin_id":"sunrise-spark","version":"0.2.0"}"#,
        ),
        (
            2 * 3600 * 1000,
            "system:config",
            "config.change",
            "server.properties view-distance 12 -> 16",
            Some("server:smp-main"),
            r#"{"path":"server.properties","before":"view-distance=12","after":"view-distance=16"}"#,
        ),
        (
            45 * 60 * 1000,
            "system:node-agent",
            "backup.create",
            "Backup snapshot started (incremental)",
            Some("server:smp-main"),
            r#"{"backup_id":"b-20261228-1345"}"#,
        ),
        (
            35 * 60 * 1000,
            "system:plugin",
            "plugin.fault",
            "Plugin sunrise-chunky quarantined: descriptor over widget cap",
            Some("server:events"),
            r#"{"plugin_id":"sunrise-chunky","code":"cap_exceeded"}"#,
        ),
        (
            2 * 60 * 1000,
            "system:watchdog",
            "crash.watchdog",
            "Watchdog stall 214ms correlated with disk I/O saturation",
            Some("server:smp-main"),
            r#"{"stall_ms":214,"artifact":"hs_err_pid1841.log"}"#,
        ),
    ];
    for (ago, actor, kind, summary, target, payload) in events {
        store.append_audit_at(
            now.saturating_sub(ago),
            actor,
            kind,
            summary,
            target,
            None,
            None,
            payload,
        );
    }
    Ok(())
}
