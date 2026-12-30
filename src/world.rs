//! Read-only world census, chunk heatmap/report, players and inventory fixtures.

use serde::{Deserialize, Serialize};

use crate::wire::{
    ChunkHeatmap, ChunkPos, ContainerRef, DisplayValue, EvidenceRef, EvidenceSource, HealthStatus,
    HeatCell, InventoryGrid, InventorySlot, InventorySource, ItemStack, KeyValueEntry, NbtView,
    PanelDescriptor, PanelWidget, Sample, ScopeRef, Series, StatCard, TimeSeries, Trend,
    TrendDirection, WidgetCommon, WidgetLayout, validate_heatmap, validate_inventory_grid,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlayerInfo {
    pub player_id: String,
    pub server_id: String,
    pub name: String,
    pub online: bool,
    pub last_seen_ms: u64,
    pub playtime_secs: u64,
    pub ping_ms: u32,
    pub ip_masked: String,
    pub operator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkReport {
    pub server_id: String,
    pub dimension: String,
    pub cx: i32,
    pub cz: i32,
    pub loaded: bool,
    pub forced: bool,
    pub entities: u32,
    pub block_entities: u32,
    pub tickets: u32,
    pub players: u16,
    pub entity_breakdown: Vec<(String, u32)>,
    pub block_entity_breakdown: Vec<(String, u32)>,
    pub ticket_breakdown: Vec<(String, u32)>,
    pub captured_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorldCensus {
    pub server_id: String,
    pub dimension: String,
    pub center: ChunkPos,
    pub radius_chunks: u16,
    pub cells: Vec<HeatCell>,
    pub captured_at_ms: u64,
}

impl WorldCensus {
    pub fn totals(&self) -> (u32, u32, u32, u64) {
        let mut e = 0u32;
        let mut b = 0u32;
        let mut t = 0u32;
        let mut p = 0u64;
        for c in &self.cells {
            e = e.saturating_add(c.entities);
            b = b.saturating_add(c.block_entities);
            t = t.saturating_add(c.tickets);
            p += c.players as u64;
        }
        (e, b, t, p)
    }

    pub fn report(&self, cx: i32, cz: i32) -> Option<ChunkReport> {
        let cell = self.cells.iter().find(|c| c.x == cx && c.z == cz)?;
        let entity_breakdown = split_breakdown(
            &[
                ("armor_stand", 64),
                ("hopper_minecart", 18),
                ("item", 12),
                ("zombie", 6),
            ],
            cell.entities,
        );
        let block_entity_breakdown = split_breakdown(
            &[("hopper", 62), ("chest", 28), ("furnace", 10)],
            cell.block_entities,
        );
        let ticket_breakdown =
            split_breakdown(&[("entity_ticking", 66), ("forced", 34)], cell.tickets);
        Some(ChunkReport {
            server_id: self.server_id.clone(),
            dimension: self.dimension.clone(),
            cx,
            cz,
            loaded: true,
            forced: cell.forced,
            entities: cell.entities,
            block_entities: cell.block_entities,
            tickets: cell.tickets,
            players: cell.players,
            entity_breakdown,
            block_entity_breakdown,
            ticket_breakdown,
            captured_at_ms: self.captured_at_ms,
        })
    }
}

fn split_breakdown<K: AsRef<str>>(buckets: &[(K, u32)], total: u32) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let weight_sum: u64 = buckets.iter().map(|(_, w)| *w as u64).sum();
    if weight_sum == 0 || total == 0 {
        return buckets
            .iter()
            .map(|(k, _)| (k.as_ref().to_string(), 0))
            .collect();
    }
    let mut assigned = 0u32;
    for (i, (k, w)) in buckets.iter().enumerate() {
        let count = if i + 1 == buckets.len() {
            total.saturating_sub(assigned)
        } else {
            ((total as u64 * *w as u64) / weight_sum) as u32
        };
        assigned = assigned.saturating_add(count);
        out.push((k.as_ref().to_string(), count));
    }
    out
}

pub fn fixture_census(server_id: &str, now_ms: u64) -> WorldCensus {
    let radius: u16 = 8;
    let mut cells = Vec::new();
    for dz in -(radius as i32)..=(radius as i32) {
        for dx in -(radius as i32)..=(radius as i32) {
            let dist = dx.abs() + dz.abs();
            let mut entities = if dist < 6 {
                (dx * 7 + dz * 13 + 40).unsigned_abs() % 22
            } else {
                0
            };
            let mut block_entities = if dist < 6 {
                (dx * 3 + dz * 5 + 11).unsigned_abs() % 9
            } else {
                0
            };
            let mut tickets = 0u32;
            let mut players = 0u16;
            let mut forced = false;
            let value = if dx == 3 && dz == -2 {
                entities = 1412;
                block_entities = 320;
                tickets = 6;
                forced = true;
                100.0
            } else if dx == -4 && dz == 5 {
                entities = 900;
                block_entities = 180;
                tickets = 3;
                forced = true;
                72.5
            } else {
                (entities as f64 * 1.0 + block_entities as f64 * 2.0) / 10.0
            };
            if dx == 0 && dz == 0 {
                players = 2;
            }
            cells.push(HeatCell {
                x: dx,
                z: dz,
                value,
                entities,
                block_entities,
                tickets,
                players,
                forced,
            });
        }
    }
    WorldCensus {
        server_id: server_id.to_string(),
        dimension: "minecraft:overworld".into(),
        center: ChunkPos { x: 0, z: 0 },
        radius_chunks: radius,
        cells,
        captured_at_ms: now_ms,
    }
}

pub fn heatmap_widget(census: &WorldCensus) -> Result<ChunkHeatmap, String> {
    let max_value = census.cells.iter().map(|c| c.value).fold(0.0f64, f64::max);
    let widget = ChunkHeatmap {
        common: common(
            "chunk_heatmap",
            "Chunk heatmap (composite)",
            12,
            8,
            0,
            census.captured_at_ms,
        ),
        dimension: census.dimension.clone(),
        center: census.center,
        radius_chunks: census.radius_chunks,
        metric: crate::wire::HeatmapMetric::Composite,
        max_value,
        legend: vec![
            crate::wire::LegendBucket {
                min: 0.0,
                max: 20.0,
                label: "low".into(),
                status: HealthStatus::Ok,
            },
            crate::wire::LegendBucket {
                min: 20.0,
                max: 50.0,
                label: "elevated".into(),
                status: HealthStatus::Warn,
            },
            crate::wire::LegendBucket {
                min: 50.0,
                max: max_value.max(51.0),
                label: "hot".into(),
                status: HealthStatus::Crit,
            },
        ],
        cells: census.cells.clone(),
        selected_chunk: Some(ChunkPos { x: 3, z: -2 }),
        report_panel_id: None,
    };
    validate_heatmap(&widget)?;
    Ok(widget)
}

fn common(
    id: &str,
    title: &str,
    col_span: u8,
    min_rows: u8,
    order: u16,
    updated_at_ms: u64,
) -> WidgetCommon {
    WidgetCommon {
        id: id.to_string(),
        title: title.to_string(),
        help: None,
        layout: WidgetLayout {
            col_span,
            min_rows,
            order,
        },
        emphasis: crate::wire::Emphasis::Normal,
        updated_at_ms,
        evidence: Vec::new(),
    }
}

pub fn fixture_players(server_id: &str, now_ms: u64) -> Vec<PlayerInfo> {
    vec![
        PlayerInfo {
            player_id: "018f9f64-4e7a-7c1a-9f0d-111111111111".into(),
            server_id: server_id.into(),
            name: "Elyra".into(),
            online: true,
            last_seen_ms: now_ms.saturating_sub(15_000),
            playtime_secs: 421_908,
            ping_ms: 28,
            ip_masked: "203.0.113.•••".into(),
            operator: false,
        },
        PlayerInfo {
            player_id: "018f9f64-4e7a-7c1a-9f0d-222222222222".into(),
            server_id: server_id.into(),
            name: "Kestrel".into(),
            online: false,
            last_seen_ms: now_ms.saturating_sub(3_600_000),
            playtime_secs: 1_204_440,
            ping_ms: 0,
            ip_masked: "198.51.100.•••".into(),
            operator: true,
        },
    ]
}

fn nbt_view(preview: &str) -> NbtView {
    NbtView {
        bytes: preview.len() as u32,
        sha256: crate::store::sha256_hex(preview.as_bytes()),
        preview: preview.to_string(),
        truncated: false,
    }
}

fn stack(item_id: &str, count: u16, name: &str, damage: Option<(u32, u32)>) -> ItemStack {
    ItemStack {
        item_id: item_id.to_string(),
        count,
        display_name: Some(name.to_string()),
        durability: damage.map(|(d, m)| crate::wire::Durability { damage: d, max: m }),
        custom_model_data: None,
        lore_preview: vec!["Frozen evidence snapshot".into()],
        nbt: nbt_view(&format!("{{id:\"{item_id}\",Count:{count}b}}")),
    }
}

fn filled_slots(capacity: u16, seed: u32) -> Vec<InventorySlot> {
    let kinds = [
        (
            "minecraft:diamond_sword",
            "Diamond Sword",
            Some((120, 1561)),
        ),
        (
            "minecraft:netherite_pickaxe",
            "Netherite Pickaxe",
            Some((410, 2031)),
        ),
        ("minecraft:golden_apple", "Golden Apple", None),
        ("minecraft:elytra", "Elytra", Some((12, 432))),
        ("minecraft:hopper", "Hopper", None),
        ("minecraft:chest", "Chest", None),
        ("minecraft:emerald_block", "Block of Emerald", None),
        ("minecraft:written_book", "Written Book", None),
    ];
    (0..capacity)
        .map(|i| {
            let idx = i as u32;
            let item = if idx.is_multiple_of(5) || (idx + seed) % 11 == 3 {
                None
            } else {
                let (id, name, dur) = kinds[((idx + seed) as usize) % kinds.len()];
                Some(stack(id, ((idx % 32) + 1) as u16, name, dur))
            };
            InventorySlot { index: i, item }
        })
        .collect()
}

fn offline_evidence(server_id: &str, now_ms: u64, sha_seed: &str) -> EvidenceRef {
    let id = "0195f1f2-0000-7000-8000-0000000000a1".to_string();
    EvidenceRef {
        id: id.clone(),
        kind: crate::wire::EvidenceKind::InventorySnapshot,
        source: EvidenceSource {
            server_id: Some(server_id.into()),
            node_id: Some("pc-fixe".into()),
            plugin_id: Some("sunrise-invsee".into()),
        },
        collected_at_ms: now_ms.saturating_sub(45 * 60 * 1000),
        sha256: crate::store::sha256_hex(sha_seed.as_bytes()),
        size_bytes: 8192,
        media_type: "application/json".into(),
        viewer_href: format!("/evidence/{id}"),
        redactions: Vec::new(),
    }
}

pub fn fixture_inventories(
    server_id: &str,
    player_id: &str,
    now_ms: u64,
) -> Vec<(String, InventoryGrid)> {
    let offline_ref = offline_evidence(server_id, now_ms, player_id);
    let offline_id = offline_ref.id.clone();
    let offline_sha = offline_ref.sha256.clone();
    let mk = |label: &str,
              id: &str,
              container: ContainerRef,
              source: InventorySource,
              capacity: u16,
              seed: u32,
              editable: bool| {
        let grid = InventoryGrid {
            common: common(id, label, 12, 8, 0, now_ms),
            container,
            source,
            revision: 107,
            capacity,
            slots: filled_slots(capacity, seed),
            editable,
            edit_action_id: None,
            captured_at_ms: now_ms.saturating_sub(30_000),
        };
        (label.to_string(), grid)
    };
    let live_source = InventorySource::Live {
        server_id: server_id.into(),
        node_id: "pc-fixe".into(),
    };
    let offline_source = InventorySource::OfflineSnapshot {
        evidence_id: offline_id,
        server_id: server_id.into(),
    };
    let mut out = vec![
        mk(
            "Inventory",
            "inventory",
            ContainerRef::PlayerInventory {
                player_id: player_id.into(),
            },
            live_source.clone(),
            41,
            1,
            false,
        ),
        mk(
            "Ender Chest",
            "ender_chest",
            ContainerRef::PlayerEnderChest {
                player_id: player_id.into(),
            },
            live_source.clone(),
            27,
            3,
            false,
        ),
        mk(
            "Armor",
            "armor",
            ContainerRef::PlayerArmor {
                player_id: player_id.into(),
            },
            live_source,
            4,
            5,
            false,
        ),
        mk(
            "Modded 256-slot Backpack",
            "modded_custom",
            ContainerRef::ModdedCustom {
                container_id: "backpack:42".into(),
                capacity: 256,
            },
            offline_source,
            256,
            7,
            false,
        ),
    ];
    // Ensure offline snapshot can be clearly identified by its capacity and digest.
    if let Some((_, grid)) = out
        .iter_mut()
        .find(|(label, _)| label.starts_with("Modded"))
    {
        grid.common.help = Some(format!("Offline snapshot evidence {}", &offline_sha[..12]));
        grid.common.evidence.push(offline_ref);
    }
    for (_, g) in &out {
        if validate_inventory_grid(g).is_err() {
            // fixtures are asserted valid in tests; keep function total
        }
    }
    out
}

pub fn fixture_panels(server_id: &str, now_ms: u64) -> Vec<PanelDescriptor> {
    let points: Vec<Sample> = (0..60)
        .map(|i| Sample {
            t_ms: now_ms.saturating_sub((59 - i) * 5000),
            v: 19.9 - ((i % 13) as f64) * 0.2 - if (38..46).contains(&i) { 1.4 } else { 0.0 },
        })
        .collect();
    let tps_panel = PanelDescriptor {
        schema_version: 1,
        panel_id: "spark.tps".into(),
        plugin_id: "sunrise-spark".into(),
        scope: ScopeRef::Server {
            server_id: server_id.into(),
        },
        title: "Spark TPS".into(),
        description: Some("TPS/MSPT/RSS and tick hotspots".into()),
        revision: 42,
        generated_at_ms: now_ms,
        widgets: vec![
            PanelWidget::TimeSeries(TimeSeries {
                common: common("tps_series", "TPS / MSPT / RSS", 12, 6, 0, now_ms),
                window_secs: 3600,
                resolution_secs: 5,
                downsample: crate::wire::DownsampleMode::Lttb,
                y_min: Some(0.0),
                y_max: Some(20.0),
                thresholds: vec![crate::wire::SeriesThreshold {
                    series_id: "tps".into(),
                    upper: 18.0,
                    status: HealthStatus::Warn,
                }],
                series: vec![Series {
                    id: "tps".into(),
                    label: "TPS 1m".into(),
                    unit: "tps".into(),
                    points,
                }],
            }),
            PanelWidget::StatCard(StatCard {
                common: common("tps_now", "Current TPS", 3, 2, 1, now_ms),
                value: DisplayValue::Number { value: 19.4 },
                status: HealthStatus::Ok,
                trend: Some(Trend {
                    direction: TrendDirection::Down,
                    delta: Some(-0.4),
                    delta_unit: Some("tps".into()),
                    window_secs: 300,
                }),
            }),
            PanelWidget::KeyValue(crate::wire::KeyValue {
                common: common("spark_meta", "Plugin metadata", 4, 2, 2, now_ms),
                entries: vec![KeyValueEntry {
                    key: "plugin".into(),
                    label: "Plugin".into(),
                    value: DisplayValue::Text {
                        text: "sunrise-spark".into(),
                    },
                    status: Some(HealthStatus::Ok),
                    link: None,
                    copyable: true,
                }],
            }),
        ],
        actions: Vec::new(),
        links: vec![crate::wire::PanelLink {
            link_id: "docs".into(),
            label: "Sunrise docs".into(),
            target: crate::wire::LinkTarget::External {
                url: "https://github.com/darkliro".into(),
            },
            icon: None,
        }],
        requested_permissions: vec!["panel.metrics.read".into()],
        read_only: true,
    };
    let audit_panel = PanelDescriptor {
        schema_version: 1,
        panel_id: "coreprotect.audit".into(),
        plugin_id: "sunrise-coreprotect".into(),
        scope: ScopeRef::Server {
            server_id: server_id.into(),
        },
        title: "Audit summary".into(),
        description: Some("Read-only audit view".into()),
        revision: 7,
        generated_at_ms: now_ms,
        widgets: vec![PanelWidget::KeyValue(crate::wire::KeyValue {
            common: common("audit_kv", "Recent actions", 6, 2, 0, now_ms),
            entries: vec![KeyValueEntry {
                key: "events_24h".into(),
                label: "Events (24h)".into(),
                value: DisplayValue::Integer { value: 1284 },
                status: Some(HealthStatus::Ok),
                link: None,
                copyable: false,
            }],
        })],
        actions: Vec::new(),
        links: Vec::new(),
        requested_permissions: vec!["panel.audit.read".into()],
        read_only: true,
    };
    vec![tps_panel, audit_panel]
}

pub const PLUGIN_CATALOG: [(&str, &str); 43] = [
    (
        "sunrise-coreprotect",
        "Clean-room block, container & entity logging with rollback, restore & preview, SDK 8.2 provenance and raw NBT (CoreProtect-compatible)",
    ),
    (
        "sunrise-worldedit",
        "Clean-room world editing, selections, schematics & brushes (WorldEdit-compatible)",
    ),
    (
        "sunrise-worldguard",
        "Clean-room region protection & flags (WorldGuard-compatible)",
    ),
    (
        "sunrise-essentials",
        "Clean-room core server commands, homes, warps & kits (EssentialsX-compatible)",
    ),
    (
        "sunrise-vault",
        "Clean-room economy & service bridge API (Vault-compatible)",
    ),
    (
        "sunrise-claims",
        "Clean-room land claiming & trust management (GriefPrevention-compatible)",
    ),
    (
        "sunrise-tab",
        "Clean-room tablist, header/footer & scoreboard formatting (TAB-compatible)",
    ),
    (
        "sunrise-multiverse",
        "Clean-room multi-world management & teleportation (Multiverse-Core-compatible)",
    ),
    (
        "sunrise-menus",
        "Clean-room inventory GUI menus (DeluxeMenus-compatible)",
    ),
    (
        "sunrise-papi",
        "Clean-room placeholder expansion engine (PlaceholderAPI-compatible)",
    ),
    (
        "sunrise-chunky",
        "Clean-room chunk pre-generation (Chunky-compatible)",
    ),
    (
        "sunrise-perms",
        "Clean-room permissions, groups, inheritance & meta (LuckPerms-compatible)",
    ),
    (
        "sunrise-moderation",
        "Clean-room bans, tempbans, mutes, warns, kicks & history (LiteBans-compatible)",
    ),
    (
        "sunrise-spark",
        "Clean-room TPS/MSPT diagnostics, host metrics, census hotspots, ping monitor, slow-tick alerts & admin panel (spark-compatible)",
    ),
    (
        "sunrise-chunkloaders",
        "Clean-room offline & force-loaded chunk manager with WorldLoad resync, quota rollback, freeze/unfreeze & top visibility",
    ),
    (
        "sunrise-banitem",
        "Clean-room hot-reloadable crash-item & dupe-item guard with NBT predicates, per-action/per-world rules & admin panel",
    ),
    (
        "sunrise-clearlag",
        "Clean-room adaptive budgeted entity/item cleanup with SDK 8.2 registry protection, tiered thresholds & admin panel",
    ),
    (
        "sunrise-backups",
        "Clean-room quiesced .tar.gz world snapshots with manifest v2, checksum verification, pinning, rotation & admin panel",
    ),
    (
        "sunrise-chat",
        "Clean-room channel-based chat with rich formatting, mentions, ignore, anti-spam & moderation hooks",
    ),
    (
        "sunrise-watchtower",
        "Clean-room SRE watchdog for plugin health, tick-budget overruns, graceful drain & audit alerts",
    ),
    (
        "sunrise-market",
        "Clean-room crash-safe auction house with escrow, atomic inventory locks & Vault economy integration",
    ),
    (
        "sunrise-combatlog",
        "Clean-room PvP combat tagging with anti-log penalties and command, pearl & elytra restrictions",
    ),
    (
        "sunrise-miningworlds",
        "Clean-room scheduled mining world provisioning, safe evacuation, seed rotation & audited resets",
    ),
    (
        "sunrise-discord",
        "Bidirectional Discord chat bridge with alerts, staff console and account linking",
    ),
    (
        "sunrise-clans",
        "Clans with roles, clan chat, allies, rivals and a shared clan bank",
    ),
    (
        "sunrise-friends",
        "Friend requests, online status and cooldown-limited friend teleports",
    ),
    (
        "sunrise-mail",
        "Offline player mail inbox and periodic server announcements",
    ),
    (
        "sunrise-voting",
        "NuVotifier-compatible vote intake with HMAC verification, rewards, streaks and vote parties",
    ),
    (
        "sunrise-skills",
        "RPG skills with XP curves, levels, active and passive perks, /skills and /mctop",
    ),
    (
        "sunrise-jobs",
        "Jobs with payouts, job levels and anti-farm rate limits for Miner, Woodcutter, Hunter, Farmer and Builder",
    ),
    (
        "sunrise-crates",
        "Virtual and physical keys, weighted loot crates, preview, broadcast announcements and open history",
    ),
    (
        "sunrise-quests",
        "Daily and weekly quests for break, kill, craft and visit objectives with rewards",
    ),
    (
        "sunrise-chestshop",
        "Player-to-player chest shops with prices, stock, owner protection, tax and /shop",
    ),
    (
        "sunrise-rtp",
        "Safe random teleport with configurable radius, world border, biome filters, cooldown, cost and /rtp",
    ),
    (
        "sunrise-graves",
        "Secure death graves with expiry timer, owner/unlock key access, item recovery and /grave",
    ),
    (
        "sunrise-backpacks",
        "Persistent permission-sized backpacks with item stacking, slot limits, persistence and /bp",
    ),
    (
        "sunrise-sleep",
        "Configurable sleep percentage with world filtering, AFK exclusion, broadcast messages and night skip",
    ),
    (
        "sunrise-holograms",
        "Persistent multi-line and paginated holograms with placeholder support, world coordinates and /holo",
    ),
    (
        "sunrise-npcs",
        "Interactive NPCs with skin and pose metadata, dialogue lines, click-to-run commands and /npc",
    ),
    (
        "sunrise-tickets",
        "In-game support tickets with staff triage priority, status workflow and panel snapshot export",
    ),
    (
        "sunrise-webmap",
        "Per-world tile index, named markers, vanish-aware player pins and /webmap with panel export",
    ),
    (
        "sunrise-anticheat",
        "Deterministic movement and combat checks with VL decay, staff alerts, progressive actions and /ac",
    ),
    (
        "sunrise-customitems",
        "Namespaced custom item and block registry with recipes, deterministic pack manifest SHA-256 and /citem",
    ),
];
