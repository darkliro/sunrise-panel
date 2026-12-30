//! Shared 40-plugin catalog metadata used by the panel and setup wizard.

#[derive(Debug, Clone, Copy)]
pub struct PluginMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub categories: &'static [&'static str],
    pub description: &'static str,
    pub panel_snapshot: bool,
}

pub const PLUGIN_COUNT: usize = 40;

pub const PLUGINS: [PluginMetadata; PLUGIN_COUNT] = [
    PluginMetadata {
        id: "sunrise-coreprotect",
        name: "Sunrise CoreProtect",
        category: "logging",
        categories: &["logging"],
        description: "Clean-room block, container & entity logging with rollback, restore & preview, SDK 8.2 provenance and raw NBT (CoreProtect-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-worldedit",
        name: "Sunrise WorldEdit",
        category: "building",
        categories: &["building"],
        description: "Clean-room world editing, selections, schematics & brushes (WorldEdit-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-worldguard",
        name: "Sunrise WorldGuard",
        category: "protection",
        categories: &["protection"],
        description: "Clean-room region protection & flags (WorldGuard-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-essentials",
        name: "Sunrise Essentials",
        category: "general",
        categories: &["general"],
        description: "Clean-room core server commands, homes, warps & kits (EssentialsX-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-vault",
        name: "Sunrise Vault",
        category: "economy",
        categories: &["economy"],
        description: "Clean-room economy & service bridge API (Vault-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-claims",
        name: "Sunrise Claims",
        category: "protection",
        categories: &["protection"],
        description: "Clean-room land claiming & trust management (GriefPrevention-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-tab",
        name: "Sunrise TAB",
        category: "ui",
        categories: &["ui"],
        description: "Clean-room tablist, header/footer & scoreboard formatting (TAB-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-multiverse",
        name: "Sunrise Multiverse",
        category: "world",
        categories: &["world"],
        description: "Clean-room multi-world management & teleportation (Multiverse-Core-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-menus",
        name: "Sunrise Menus",
        category: "ui",
        categories: &["ui"],
        description: "Clean-room inventory GUI menus (DeluxeMenus-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-papi",
        name: "Sunrise PAPI",
        category: "api",
        categories: &["api"],
        description: "Clean-room placeholder expansion engine (PlaceholderAPI-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-chunky",
        name: "Sunrise Chunky",
        category: "world",
        categories: &["world"],
        description: "Clean-room chunk pre-generation (Chunky-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-perms",
        name: "Sunrise Perms",
        category: "permissions",
        categories: &["permissions"],
        description: "Clean-room permissions, groups, inheritance & meta (LuckPerms-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-moderation",
        name: "Sunrise Moderation",
        category: "moderation",
        categories: &["moderation"],
        description: "Clean-room bans, tempbans, mutes, warns, kicks & history (LiteBans-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-spark",
        name: "Sunrise Spark",
        category: "diagnostics",
        categories: &["diagnostics"],
        description: "Clean-room TPS/MSPT diagnostics, host metrics, census hotspots, ping monitor, slow-tick alerts & admin panel (spark-compatible)",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-chunkloaders",
        name: "Sunrise Chunkloaders",
        category: "world",
        categories: &["world"],
        description: "Clean-room offline & force-loaded chunk manager with WorldLoad resync, quota rollback, freeze/unfreeze & top visibility",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-banitem",
        name: "Sunrise BanItem",
        category: "moderation",
        categories: &["moderation"],
        description: "Clean-room hot-reloadable crash-item & dupe-item guard with NBT predicates, per-action/per-world rules & admin panel",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-clearlag",
        name: "Sunrise ClearLag",
        category: "performance",
        categories: &["performance"],
        description: "Clean-room adaptive budgeted entity/item cleanup with SDK 8.2 registry protection, tiered thresholds & admin panel",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-backups",
        name: "Sunrise Backups",
        category: "operations",
        categories: &["operations"],
        description: "Clean-room quiesced .tar.gz world snapshots with manifest v2, checksum verification, pinning, rotation & admin panel",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-chat",
        name: "Sunrise Chat",
        category: "chat",
        categories: &["chat"],
        description: "Clean-room channel-based chat with rich formatting, mentions, ignore, anti-spam & moderation hooks",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-watchtower",
        name: "Sunrise Watchtower",
        category: "management",
        categories: &["management"],
        description: "Clean-room SRE watchdog for plugin health, tick-budget overruns, graceful drain & audit alerts",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-market",
        name: "Sunrise Market",
        category: "economy",
        categories: &["economy"],
        description: "Clean-room crash-safe auction house with escrow, atomic inventory locks & Vault economy integration",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-combatlog",
        name: "Sunrise CombatLog",
        category: "pvp",
        categories: &["pvp"],
        description: "Clean-room PvP combat tagging with anti-log penalties and command, pearl & elytra restrictions",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-miningworlds",
        name: "Sunrise Mining Worlds",
        category: "worldgen",
        categories: &["worldgen"],
        description: "Clean-room scheduled mining world provisioning, safe evacuation, seed rotation & audited resets",
        panel_snapshot: false,
    },
    PluginMetadata {
        id: "sunrise-discord",
        name: "Sunrise Discord",
        category: "chat",
        categories: &["chat", "management"],
        description: "Bidirectional Discord chat bridge with alerts, staff console and account linking",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-clans",
        name: "Sunrise Clans",
        category: "social",
        categories: &["social", "management"],
        description: "Clans with roles, clan chat, allies, rivals and a shared clan bank",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-friends",
        name: "Sunrise Friends",
        category: "social",
        categories: &["social"],
        description: "Friend requests, online status and cooldown-limited friend teleports",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-mail",
        name: "Sunrise Mail",
        category: "social",
        categories: &["social", "management"],
        description: "Offline player mail inbox and periodic server announcements",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-voting",
        name: "Sunrise Voting",
        category: "economy",
        categories: &["economy", "social"],
        description: "NuVotifier-compatible vote intake with HMAC verification, rewards, streaks and vote parties",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-skills",
        name: "Sunrise Skills",
        category: "gameplay",
        categories: &["gameplay", "rpg"],
        description: "RPG skills with XP curves, levels, active and passive perks, /skills and /mctop",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-jobs",
        name: "Sunrise Jobs",
        category: "economy",
        categories: &["economy", "jobs"],
        description: "Jobs with payouts, job levels and anti-farm rate limits for Miner, Woodcutter, Hunter, Farmer and Builder",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-crates",
        name: "Sunrise Crates",
        category: "economy",
        categories: &["economy", "rewards"],
        description: "Virtual and physical keys, weighted loot crates, preview, broadcast announcements and open history",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-quests",
        name: "Sunrise Quests",
        category: "gameplay",
        categories: &["gameplay", "quests"],
        description: "Daily and weekly quests for break, kill, craft and visit objectives with rewards",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-chestshop",
        name: "Sunrise ChestShop",
        category: "economy",
        categories: &["economy", "trading"],
        description: "Player-to-player chest shops with prices, stock, owner protection, tax and /shop",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-rtp",
        name: "Sunrise RTP",
        category: "gameplay",
        categories: &["gameplay", "rpg"],
        description: "Safe random teleport with configurable radius, world border, biome filters, cooldown, cost and /rtp",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-graves",
        name: "Sunrise Graves",
        category: "gameplay",
        categories: &["gameplay", "rpg"],
        description: "Secure death graves with expiry timer, owner/unlock key access, item recovery and /grave",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-backpacks",
        name: "Sunrise Backpacks",
        category: "gameplay",
        categories: &["gameplay", "management"],
        description: "Persistent permission-sized backpacks with item stacking, slot limits, persistence and /bp",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-sleep",
        name: "Sunrise Sleep",
        category: "gameplay",
        categories: &["gameplay", "management"],
        description: "Configurable sleep percentage with world filtering, AFK exclusion, broadcast messages and night skip",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-holograms",
        name: "Sunrise Holograms",
        category: "decoration",
        categories: &["decoration", "management"],
        description: "Persistent multi-line and paginated holograms with placeholder support, world coordinates and /holo",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-npcs",
        name: "Sunrise NPCs",
        category: "decoration",
        categories: &["decoration", "gameplay"],
        description: "Interactive NPCs with skin and pose metadata, dialogue lines, click-to-run commands and /npc",
        panel_snapshot: true,
    },
    PluginMetadata {
        id: "sunrise-tickets",
        name: "Sunrise Tickets",
        category: "management",
        categories: &["management", "moderation"],
        description: "In-game support tickets with staff triage priority, status workflow and panel snapshot export",
        panel_snapshot: true,
    },
];

pub fn lookup(id: &str) -> Option<&'static PluginMetadata> {
    PLUGINS.iter().find(|p| p.id == id)
}

pub fn categories() -> Vec<&'static str> {
    let mut all: Vec<&'static str> = Vec::new();
    for p in PLUGINS {
        for c in p.categories {
            if !all.contains(c) {
                all.push(c);
            }
        }
    }
    all.sort_unstable();
    all
}

pub fn is_snapshot_plugin(id: &str) -> bool {
    lookup(id).is_some_and(|p| p.panel_snapshot)
}
