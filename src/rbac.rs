//! Fail-closed RBAC policy engine, closed ActionKind policy, and signed ActorAssertion.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::{constant_time_eq, make_uuidv7, random_bytes, sha256_hex};
use crate::wire::{ActionKind, DangerLevel};

pub const PANEL_POLICY_VERSION: u64 = 1;
pub const MAX_ASSERTION_TTL_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Helper,
    Moderator,
    Admin,
    Owner,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Helper => "helper",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "helper" => Some(Self::Helper),
            "moderator" => Some(Self::Moderator),
            "admin" => Some(Self::Admin),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Viewer => 0,
            Self::Helper => 1,
            Self::Moderator => 2,
            Self::Admin => 3,
            Self::Owner => 4,
        }
    }

    pub fn has(self, permission: Permission) -> bool {
        match self {
            Self::Viewer => matches!(
                permission,
                Permission::PanelRead
                    | Permission::PanelMetricsRead
                    | Permission::PanelHostRead
                    | Permission::PanelChunksRead
                    | Permission::PanelLogsRead
                    | Permission::PanelProxyRead
                    | Permission::PanelModsRead
            ),
            Self::Helper => {
                Self::Viewer.has(permission)
                    || matches!(
                        permission,
                        Permission::PanelPlayersRead
                            | Permission::PanelInvseeRead
                            | Permission::PanelReportsRead
                            | Permission::PanelAnticheatRead
                            | Permission::PanelEconomyRead
                            | Permission::PanelAuditRead
                            | Permission::PanelStaffHandover
                    )
            }
            Self::Moderator => {
                Self::Helper.has(permission)
                    || matches!(
                        permission,
                        Permission::PanelReportsTriage
                            | Permission::PanelAnticheatReview
                            | Permission::PanelEconomyCase
                            | Permission::PanelModerationKick
                            | Permission::PanelModerationMute
                            | Permission::PanelModerationBan
                            | Permission::PanelModerationUnban
                            | Permission::PanelAnnouncementsSend
                            | Permission::PanelAppealsHandle
                            | Permission::PanelLiveopsManage
                    )
            }
            Self::Admin => {
                Self::Moderator.has(permission)
                    || matches!(
                        permission,
                        Permission::PanelInvseeEdit
                            | Permission::PanelIpUnmask
                            | Permission::PanelConsoleRead
                            | Permission::PanelConsoleWrite
                            | Permission::PanelLifecycleExecute
                            | Permission::PanelFilesRead
                            | Permission::PanelFilesWrite
                            | Permission::PanelFilesDelete
                            | Permission::PanelBackupRead
                            | Permission::PanelBackupExecute
                            | Permission::PanelCronManage
                            | Permission::PanelConfigRead
                            | Permission::PanelConfigEdit
                            | Permission::PanelPermsRead
                            | Permission::PanelPermsEdit
                            | Permission::PanelRollbackPreview
                            | Permission::PanelRollbackExecute
                            | Permission::PanelProxyDrain
                            | Permission::PanelProxyManage
                            | Permission::PanelRollingRestartManage
                            | Permission::PanelTokensManage
                            | Permission::PanelModsManage
                            | Permission::PanelDatapacksRead
                            | Permission::PanelDatapacksManage
                            | Permission::PanelResourcepacksRead
                            | Permission::PanelResourcepacksManage
                    )
            }
            Self::Owner => true,
        }
    }

    pub fn can_grant(self, role: Role) -> bool {
        self == Self::Owner || role.rank() <= self.rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    PanelRead,
    PanelMetricsRead,
    PanelHostRead,
    PanelChunksRead,
    PanelLogsRead,
    PanelProxyRead,
    PanelPlayersRead,
    PanelInvseeRead,
    PanelReportsRead,
    PanelAnticheatRead,
    PanelEconomyRead,
    PanelAuditRead,
    PanelStaffHandover,
    PanelReportsTriage,
    PanelAnticheatReview,
    PanelEconomyCase,
    PanelModerationKick,
    PanelModerationMute,
    PanelModerationBan,
    PanelModerationUnban,
    PanelAnnouncementsSend,
    PanelAppealsHandle,
    PanelLiveopsManage,
    PanelInvseeEdit,
    PanelIpUnmask,
    PanelConsoleRead,
    PanelConsoleWrite,
    PanelLifecycleExecute,
    PanelFilesRead,
    PanelFilesWrite,
    PanelFilesDelete,
    PanelBackupRead,
    PanelBackupExecute,
    PanelCronManage,
    PanelConfigRead,
    PanelConfigEdit,
    PanelPermsRead,
    PanelPermsEdit,
    PanelRollbackPreview,
    PanelRollbackExecute,
    PanelProxyDrain,
    PanelProxyManage,
    PanelRollingRestartManage,
    PanelTokensManage,
    PanelPolicyManage,
    PanelNodesManage,
    PanelAuditExport,
    PanelModsRead,
    PanelModsManage,
    PanelModsRollout,
    PanelDatapacksRead,
    PanelDatapacksManage,
    PanelResourcepacksRead,
    PanelResourcepacksManage,
}

impl Permission {
    pub const ALL: &'static [Permission] = &[
        Permission::PanelRead,
        Permission::PanelMetricsRead,
        Permission::PanelHostRead,
        Permission::PanelChunksRead,
        Permission::PanelLogsRead,
        Permission::PanelProxyRead,
        Permission::PanelPlayersRead,
        Permission::PanelInvseeRead,
        Permission::PanelReportsRead,
        Permission::PanelAnticheatRead,
        Permission::PanelEconomyRead,
        Permission::PanelAuditRead,
        Permission::PanelStaffHandover,
        Permission::PanelReportsTriage,
        Permission::PanelAnticheatReview,
        Permission::PanelEconomyCase,
        Permission::PanelModerationKick,
        Permission::PanelModerationMute,
        Permission::PanelModerationBan,
        Permission::PanelModerationUnban,
        Permission::PanelAnnouncementsSend,
        Permission::PanelAppealsHandle,
        Permission::PanelLiveopsManage,
        Permission::PanelInvseeEdit,
        Permission::PanelIpUnmask,
        Permission::PanelConsoleRead,
        Permission::PanelConsoleWrite,
        Permission::PanelLifecycleExecute,
        Permission::PanelFilesRead,
        Permission::PanelFilesWrite,
        Permission::PanelFilesDelete,
        Permission::PanelBackupRead,
        Permission::PanelBackupExecute,
        Permission::PanelCronManage,
        Permission::PanelConfigRead,
        Permission::PanelConfigEdit,
        Permission::PanelPermsRead,
        Permission::PanelPermsEdit,
        Permission::PanelRollbackPreview,
        Permission::PanelRollbackExecute,
        Permission::PanelProxyDrain,
        Permission::PanelProxyManage,
        Permission::PanelRollingRestartManage,
        Permission::PanelTokensManage,
        Permission::PanelPolicyManage,
        Permission::PanelNodesManage,
        Permission::PanelAuditExport,
        Permission::PanelModsRead,
        Permission::PanelModsManage,
        Permission::PanelModsRollout,
        Permission::PanelDatapacksRead,
        Permission::PanelDatapacksManage,
        Permission::PanelResourcepacksRead,
        Permission::PanelResourcepacksManage,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PanelRead => "panel.read",
            Self::PanelMetricsRead => "panel.metrics.read",
            Self::PanelHostRead => "panel.host.read",
            Self::PanelChunksRead => "panel.chunks.read",
            Self::PanelLogsRead => "panel.logs.read",
            Self::PanelProxyRead => "panel.proxy.read",
            Self::PanelPlayersRead => "panel.players.read",
            Self::PanelInvseeRead => "panel.invsee.read",
            Self::PanelReportsRead => "panel.reports.read",
            Self::PanelAnticheatRead => "panel.anticheat.read",
            Self::PanelEconomyRead => "panel.economy.read",
            Self::PanelAuditRead => "panel.audit.read",
            Self::PanelStaffHandover => "panel.staff.handover",
            Self::PanelReportsTriage => "panel.reports.triage",
            Self::PanelAnticheatReview => "panel.anticheat.review",
            Self::PanelEconomyCase => "panel.economy.case",
            Self::PanelModerationKick => "panel.moderation.kick",
            Self::PanelModerationMute => "panel.moderation.mute",
            Self::PanelModerationBan => "panel.moderation.ban",
            Self::PanelModerationUnban => "panel.moderation.unban",
            Self::PanelAnnouncementsSend => "panel.announcements.send",
            Self::PanelAppealsHandle => "panel.appeals.handle",
            Self::PanelLiveopsManage => "panel.liveops.manage",
            Self::PanelInvseeEdit => "panel.invsee.edit",
            Self::PanelIpUnmask => "panel.ip.unmask",
            Self::PanelConsoleRead => "panel.console.read",
            Self::PanelConsoleWrite => "panel.console.write",
            Self::PanelLifecycleExecute => "panel.lifecycle.execute",
            Self::PanelFilesRead => "panel.files.read",
            Self::PanelFilesWrite => "panel.files.write",
            Self::PanelFilesDelete => "panel.files.delete",
            Self::PanelBackupRead => "panel.backup.read",
            Self::PanelBackupExecute => "panel.backup.execute",
            Self::PanelCronManage => "panel.cron.manage",
            Self::PanelConfigRead => "panel.config.read",
            Self::PanelConfigEdit => "panel.config.edit",
            Self::PanelPermsRead => "panel.perms.read",
            Self::PanelPermsEdit => "panel.perms.edit",
            Self::PanelRollbackPreview => "panel.rollback.preview",
            Self::PanelRollbackExecute => "panel.rollback.execute",
            Self::PanelProxyDrain => "panel.proxy.drain",
            Self::PanelProxyManage => "panel.proxy.manage",
            Self::PanelRollingRestartManage => "panel.rolling_restart.manage",
            Self::PanelTokensManage => "panel.tokens.manage",
            Self::PanelPolicyManage => "panel.policy.manage",
            Self::PanelNodesManage => "panel.nodes.manage",
            Self::PanelAuditExport => "panel.audit.export",
            Self::PanelModsRead => "panel.mods.read",
            Self::PanelModsManage => "panel.mods.manage",
            Self::PanelModsRollout => "panel.mods.rollout",
            Self::PanelDatapacksRead => "panel.datapacks.read",
            Self::PanelDatapacksManage => "panel.datapacks.manage",
            Self::PanelResourcepacksRead => "panel.resourcepacks.read",
            Self::PanelResourcepacksManage => "panel.resourcepacks.manage",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.as_str() == s)
    }

    /// Critical nodes require an explicit grant at the exact target scope for Admin.
    pub fn requires_explicit_target_scope(self) -> bool {
        matches!(
            self,
            Self::PanelIpUnmask
                | Self::PanelFilesWrite
                | Self::PanelFilesDelete
                | Self::PanelConfigEdit
                | Self::PanelPermsEdit
                | Self::PanelRollbackExecute
                | Self::PanelModsManage
                | Self::PanelModsRollout
                | Self::PanelDatapacksManage
                | Self::PanelResourcepacksManage
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Scope {
    Network,
    Node { node_id: String },
    Server { server_id: String },
    Proxy { proxy_id: String },
}

impl Scope {
    pub fn parts(&self) -> (&'static str, String) {
        match self {
            Self::Network => ("network", String::new()),
            Self::Node { node_id } => ("node", node_id.clone()),
            Self::Server { server_id } => ("server", server_id.clone()),
            Self::Proxy { proxy_id } => ("proxy", proxy_id.clone()),
        }
    }

    pub fn from_parts(kind: &str, id: &str) -> Option<Self> {
        match kind {
            "network" if id.is_empty() => Some(Self::Network),
            "node" if !id.is_empty() => Some(Self::Node {
                node_id: id.to_string(),
            }),
            "server" if !id.is_empty() => Some(Self::Server {
                server_id: id.to_string(),
            }),
            "proxy" if !id.is_empty() => Some(Self::Proxy {
                proxy_id: id.to_string(),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetScope {
    Network,
    Node {
        node_id: String,
    },
    Server {
        server_id: String,
        #[serde(default)]
        node_id: Option<String>,
    },
    Proxy {
        proxy_id: String,
    },
}

impl TargetScope {
    pub fn as_scope(&self) -> Scope {
        match self {
            Self::Network => Scope::Network,
            Self::Node { node_id } => Scope::Node {
                node_id: node_id.clone(),
            },
            Self::Server { server_id, .. } => Scope::Server {
                server_id: server_id.clone(),
            },
            Self::Proxy { proxy_id } => Scope::Proxy {
                proxy_id: proxy_id.clone(),
            },
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Network => "network".into(),
            Self::Node { node_id } => format!("node:{node_id}"),
            Self::Server { server_id, .. } => format!("server:{server_id}"),
            Self::Proxy { proxy_id } => format!("proxy:{proxy_id}"),
        }
    }
}

impl Scope {
    pub fn label(&self) -> String {
        match self {
            Self::Network => "network".into(),
            Self::Node { node_id } => format!("node:{node_id}"),
            Self::Server { server_id } => format!("server:{server_id}"),
            Self::Proxy { proxy_id } => format!("proxy:{proxy_id}"),
        }
    }

    pub fn covers(&self, target: &TargetScope) -> bool {
        match (self, target) {
            (Scope::Network, _) => true,
            (Scope::Node { node_id }, TargetScope::Node { node_id: t }) => node_id == t,
            (
                Scope::Node { node_id },
                TargetScope::Server {
                    node_id: Some(t), ..
                },
            ) => node_id == t,
            (Scope::Server { server_id }, TargetScope::Server { server_id: t, .. }) => {
                server_id == t
            }
            (Scope::Proxy { proxy_id }, TargetScope::Proxy { proxy_id: t }) => proxy_id == t,
            _ => false,
        }
    }

    pub fn is_exact(&self, target: &TargetScope) -> bool {
        match (self, target) {
            (Scope::Network, TargetScope::Network) => true,
            (Scope::Node { node_id }, TargetScope::Node { node_id: t }) => node_id == t,
            (Scope::Server { server_id }, TargetScope::Server { server_id: t, .. }) => {
                server_id == t
            }
            (Scope::Proxy { proxy_id }, TargetScope::Proxy { proxy_id: t }) => proxy_id == t,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub role: Role,
    pub scope: Scope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub role: Role,
    pub scope: Scope,
    pub permission: Permission,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    DefaultDeny,
    UnknownAction,
    UnknownPermission,
    StalePolicy,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DefaultDeny => "default_deny",
            Self::UnknownAction => "unknown_action_kind",
            Self::UnknownPermission => "unknown_permission",
            Self::StalePolicy => "stale_policy",
        }
    }
}

pub fn action_permission(kind: ActionKind) -> Option<Permission> {
    Some(match kind {
        ActionKind::InventorySlotEdit => Permission::PanelInvseeEdit,
        ActionKind::ServerLifecycle => Permission::PanelLifecycleExecute,
        ActionKind::ConsoleCommand => Permission::PanelConsoleWrite,
        ActionKind::ModerationWarn => Permission::PanelModerationKick,
        ActionKind::ModerationKick => Permission::PanelModerationKick,
        ActionKind::ModerationMute => Permission::PanelModerationMute,
        ActionKind::ModerationTempban => Permission::PanelModerationBan,
        ActionKind::ModerationBan => Permission::PanelModerationBan,
        ActionKind::ModerationUnban => Permission::PanelModerationUnban,
        ActionKind::AnnouncementSend => Permission::PanelAnnouncementsSend,
        ActionKind::FileWrite | ActionKind::FileRename | ActionKind::FileUploadCommit => {
            Permission::PanelFilesWrite
        }
        ActionKind::FileDelete => Permission::PanelFilesDelete,
        ActionKind::BackupCreate
        | ActionKind::BackupRestore
        | ActionKind::BackupDelete
        | ActionKind::BackupPin
        | ActionKind::BackupUnpin => Permission::PanelBackupExecute,
        ActionKind::CronUpsert | ActionKind::CronDelete | ActionKind::CronRunNow => {
            Permission::PanelCronManage
        }
        ActionKind::RollbackExecute => Permission::PanelRollbackExecute,
        ActionKind::ConfigApply | ActionKind::ConfigUndo => Permission::PanelConfigEdit,
        ActionKind::PermissionTreeApply | ActionKind::PermissionTreeUndo => {
            Permission::PanelPermsEdit
        }
        ActionKind::ProxyBackendAdd
        | ActionKind::ProxyBackendUndrain
        | ActionKind::ProxyMaintenanceSet
        | ActionKind::ProxyMotdSet
        | ActionKind::ProxyForcedHostsSet
        | ActionKind::ProxyCapSet
        | ActionKind::ProxyBackendRemove
        | ActionKind::ProxyTransferPlayer => Permission::PanelProxyManage,
        ActionKind::ProxyBackendDrain => Permission::PanelProxyDrain,
        ActionKind::RollingRestartStart
        | ActionKind::RollingRestartPause
        | ActionKind::RollingRestartAbort
        | ActionKind::RollingRestartResume => Permission::PanelRollingRestartManage,
        ActionKind::ReportClaim
        | ActionKind::ReportClose
        | ActionKind::ReportEscalate
        | ActionKind::ReportComment => Permission::PanelReportsTriage,
        ActionKind::AnticheatDecision => Permission::PanelAnticheatReview,
        ActionKind::EconomyCaseCreate | ActionKind::EconomyCaseUpdate => {
            Permission::PanelEconomyCase
        }
        ActionKind::PlayerIpUnmask => Permission::PanelIpUnmask,
        ActionKind::AppealDecide => Permission::PanelAppealsHandle,
        ActionKind::LiveOpsSchedule | ActionKind::LiveOpsCancel => Permission::PanelLiveopsManage,
        ActionKind::StaffHandoverWrite => Permission::PanelStaffHandover,
        ActionKind::ModInstallCatalog
        | ActionKind::ModUploadInstall
        | ActionKind::ModEnable
        | ActionKind::ModDisable
        | ActionKind::ModUpdate
        | ActionKind::ModRemove
        | ActionKind::ModRollback => Permission::PanelModsManage,
        ActionKind::ModFleetRollout => Permission::PanelModsRollout,
        ActionKind::DatapackInstall
        | ActionKind::DatapackEnable
        | ActionKind::DatapackDisable
        | ActionKind::DatapackReorder
        | ActionKind::DatapackRemove
        | ActionKind::DatapackRollback
        | ActionKind::DatapackReload => Permission::PanelDatapacksManage,
        ActionKind::ResourcePackUpload
        | ActionKind::ResourcePackActivate
        | ActionKind::ResourcePackExternalUrlSet
        | ActionKind::ResourcePackRemove
        | ActionKind::ResourcePackRollback => Permission::PanelResourcepacksManage,
        ActionKind::ServerPropertiesApply => Permission::PanelConfigEdit,
    })
}

fn danger_rank(d: DangerLevel) -> u8 {
    match d {
        DangerLevel::Low => 0,
        DangerLevel::Medium => 1,
        DangerLevel::High => 2,
        DangerLevel::Destructive => 3,
    }
}

pub fn max_danger(a: DangerLevel, b: DangerLevel) -> DangerLevel {
    if danger_rank(a) >= danger_rank(b) {
        a
    } else {
        b
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionPolicy {
    pub permission: Permission,
    pub danger: DangerLevel,
    pub requires_reason: bool,
    pub requires_step_up: bool,
}

pub fn base_action_policy(kind: ActionKind) -> ActionPolicy {
    let permission = action_permission(kind).unwrap_or(Permission::PanelInvseeEdit);
    let (danger, requires_reason, requires_step_up) = match kind {
        ActionKind::InventorySlotEdit => (DangerLevel::High, true, true),
        ActionKind::ServerLifecycle => (DangerLevel::Medium, true, false),
        ActionKind::ConsoleCommand => (DangerLevel::Destructive, true, true),
        ActionKind::ModerationWarn | ActionKind::ModerationMute => (DangerLevel::High, true, false),
        ActionKind::ModerationKick | ActionKind::ModerationTempban | ActionKind::ModerationBan => {
            (DangerLevel::High, true, true)
        }
        ActionKind::ModerationUnban => (DangerLevel::High, true, false),
        ActionKind::AnnouncementSend => (DangerLevel::Medium, true, false),
        ActionKind::FileWrite
        | ActionKind::FileDelete
        | ActionKind::FileRename
        | ActionKind::FileUploadCommit => (DangerLevel::Destructive, true, true),
        ActionKind::BackupCreate | ActionKind::BackupPin | ActionKind::BackupUnpin => {
            (DangerLevel::Low, false, false)
        }
        ActionKind::BackupRestore | ActionKind::BackupDelete => {
            (DangerLevel::Destructive, true, true)
        }
        ActionKind::CronUpsert | ActionKind::CronDelete | ActionKind::CronRunNow => {
            (DangerLevel::High, true, false)
        }
        ActionKind::RollbackExecute => (DangerLevel::Destructive, true, true),
        ActionKind::ConfigApply | ActionKind::ConfigUndo | ActionKind::ServerPropertiesApply => {
            (DangerLevel::Destructive, true, true)
        }
        ActionKind::PermissionTreeApply | ActionKind::PermissionTreeUndo => {
            (DangerLevel::Destructive, true, true)
        }
        ActionKind::ProxyBackendAdd
        | ActionKind::ProxyBackendUndrain
        | ActionKind::ProxyMaintenanceSet
        | ActionKind::ProxyMotdSet
        | ActionKind::ProxyForcedHostsSet
        | ActionKind::ProxyCapSet => (DangerLevel::Medium, true, false),
        ActionKind::ProxyBackendDrain => (DangerLevel::High, true, false),
        ActionKind::ProxyBackendRemove | ActionKind::ProxyTransferPlayer => {
            (DangerLevel::Destructive, true, true)
        }
        ActionKind::RollingRestartStart
        | ActionKind::RollingRestartPause
        | ActionKind::RollingRestartAbort
        | ActionKind::RollingRestartResume => (DangerLevel::High, true, false),
        ActionKind::ReportClaim
        | ActionKind::ReportComment
        | ActionKind::ReportEscalate
        | ActionKind::ReportClose => (DangerLevel::Medium, true, false),
        ActionKind::AnticheatDecision => (DangerLevel::High, true, false),
        ActionKind::EconomyCaseCreate | ActionKind::EconomyCaseUpdate => {
            (DangerLevel::Medium, true, false)
        }
        ActionKind::PlayerIpUnmask => (DangerLevel::Destructive, true, true),
        ActionKind::AppealDecide => (DangerLevel::High, true, false),
        ActionKind::LiveOpsSchedule | ActionKind::LiveOpsCancel => {
            (DangerLevel::Medium, true, false)
        }
        ActionKind::StaffHandoverWrite => (DangerLevel::Low, false, false),
        ActionKind::ModInstallCatalog
        | ActionKind::ModUploadInstall
        | ActionKind::ModEnable
        | ActionKind::ModDisable
        | ActionKind::ModUpdate
        | ActionKind::ModRemove
        | ActionKind::ModRollback
        | ActionKind::ModFleetRollout
        | ActionKind::DatapackInstall
        | ActionKind::DatapackEnable
        | ActionKind::DatapackDisable
        | ActionKind::DatapackReorder
        | ActionKind::DatapackRemove
        | ActionKind::DatapackRollback
        | ActionKind::DatapackReload => (DangerLevel::Destructive, true, true),
        ActionKind::ResourcePackUpload
        | ActionKind::ResourcePackActivate
        | ActionKind::ResourcePackExternalUrlSet
        | ActionKind::ResourcePackRemove
        | ActionKind::ResourcePackRollback => (DangerLevel::Destructive, true, true),
    };
    ActionPolicy {
        permission,
        danger,
        requires_reason,
        requires_step_up,
    }
}

/// Effective policy = host floor raised by optional mutation subtype and by plugin claim.
/// Plugin declared danger can only raise the floor, never lower it.
pub fn effective_action_policy(
    kind: ActionKind,
    plugin_declared: Option<DangerLevel>,
    subtype_floor: Option<DangerLevel>,
) -> ActionPolicy {
    let mut p = base_action_policy(kind);
    if let Some(floor) = subtype_floor {
        p.danger = max_danger(p.danger, floor);
    }
    if let Some(plugin) = plugin_declared {
        p.danger = max_danger(p.danger, plugin);
    }
    if p.danger == DangerLevel::Destructive {
        p.requires_step_up = true;
    }
    p
}

/// Diagnostic-only plugin claim, matching PanelAction/descriptor fields.
#[derive(Debug, Clone, Default)]
pub struct PluginActionClaim {
    pub declared_danger: Option<DangerLevel>,
    pub requested_permissions: Vec<String>,
}

pub fn authorize(
    grants: &[Grant],
    permission: Permission,
    target: &TargetScope,
) -> Result<Authorization, DenyReason> {
    let mut best: Option<(u8, Authorization)> = None;
    for grant in grants {
        if !grant.role.has(permission) {
            continue;
        }
        if !grant.scope.covers(target) {
            continue;
        }
        if permission.requires_explicit_target_scope()
            && !grant.scope.is_exact(target)
            && !(grant.role == Role::Owner && grant.scope == Scope::Network)
        {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(rank, _)| grant.role.rank() > *rank)
        {
            best = Some((
                grant.role.rank(),
                Authorization {
                    role: grant.role,
                    scope: grant.scope.clone(),
                    permission,
                },
            ));
        }
    }
    best.map(|(_, auth)| auth).ok_or(DenyReason::DefaultDeny)
}

/// Authorize a closed ActionKind ignoring all plugin-declared permissions.
pub fn authorize_action(
    grants: &[Grant],
    kind: ActionKind,
    target: &TargetScope,
    plugin: Option<&PluginActionClaim>,
    subtype_floor: Option<DangerLevel>,
) -> Result<(Authorization, ActionPolicy), DenyReason> {
    let permission = action_permission(kind).ok_or(DenyReason::UnknownAction)?;
    let auth = authorize(grants, permission, target)?;
    let policy =
        effective_action_policy(kind, plugin.and_then(|p| p.declared_danger), subtype_floor);
    // requested_permissions are deliberately ignored for authorization.
    let _ = plugin.map(|p| &p.requested_permissions);
    Ok((auth, policy))
}

// ─── HMAC-SHA256 ActorAssertion ─────────────────────────────────────────────

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

pub fn sign_hex(secret: &[u8], message: &[u8]) -> String {
    hex::encode(hmac_sha256(secret, message))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorAssertion {
    pub schema_version: u16,
    pub assertion_id: String,
    pub actor_id: String,
    pub role: Role,
    pub scope: Scope,
    pub permission: Permission,
    pub action_kind: ActionKind,
    pub target_fingerprint: String,
    pub node_id: Option<String>,
    pub server_id: Option<String>,
    pub expected_revision: u64,
    pub request_id: String,
    pub idempotency_key: String,
    pub policy_version: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Serialize)]
struct AssertionSigningPayload<'a> {
    schema_version: u16,
    assertion_id: &'a str,
    actor_id: &'a str,
    role: Role,
    scope: &'a Scope,
    permission: Permission,
    action_kind: ActionKind,
    target_fingerprint: &'a str,
    node_id: Option<&'a str>,
    server_id: Option<&'a str>,
    expected_revision: u64,
    request_id: &'a str,
    idempotency_key: &'a str,
    policy_version: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    nonce: &'a str,
}

impl ActorAssertion {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let payload = AssertionSigningPayload {
            schema_version: self.schema_version,
            assertion_id: &self.assertion_id,
            actor_id: &self.actor_id,
            role: self.role,
            scope: &self.scope,
            permission: self.permission,
            action_kind: self.action_kind,
            target_fingerprint: &self.target_fingerprint,
            node_id: self.node_id.as_deref(),
            server_id: self.server_id.as_deref(),
            expected_revision: self.expected_revision,
            request_id: &self.request_id,
            idempotency_key: &self.idempotency_key,
            policy_version: self.policy_version,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            nonce: &self.nonce,
        };
        serde_json::to_vec(&payload).unwrap_or_default()
    }

    pub fn sign(&mut self, secret: &[u8]) {
        let bytes = self.signing_bytes();
        self.signature = sign_hex(secret, &bytes);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        secret: &[u8],
        actor_id: &str,
        role: Role,
        scope: Scope,
        permission: Permission,
        action_kind: ActionKind,
        target_fingerprint: &str,
        node_id: Option<&str>,
        server_id: Option<&str>,
        expected_revision: u64,
        request_id: &str,
        idempotency_key: &str,
        policy_version: u64,
        now_ms: u64,
    ) -> Self {
        let nonce = random_bytes(16)
            .map(hex::encode)
            .unwrap_or_else(|_| make_uuidv7(now_ms));
        let mut a = Self {
            schema_version: 1,
            assertion_id: make_uuidv7(now_ms),
            actor_id: actor_id.to_string(),
            role,
            scope,
            permission,
            action_kind,
            target_fingerprint: target_fingerprint.to_string(),
            node_id: node_id.map(str::to_string),
            server_id: server_id.map(str::to_string),
            expected_revision,
            request_id: request_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            policy_version,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(MAX_ASSERTION_TTL_MS),
            nonce,
            signature: String::new(),
        };
        a.sign(secret);
        a
    }
}

#[derive(Debug, Clone)]
pub struct AssertionExpectation<'a> {
    pub actor_id: &'a str,
    pub permission: Permission,
    pub action_kind: ActionKind,
    pub target_fingerprint: &'a str,
    pub node_id: Option<&'a str>,
    pub server_id: Option<&'a str>,
    pub expected_revision: u64,
    pub request_id: &'a str,
    pub idempotency_key: &'a str,
    pub policy_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionError {
    Forged,
    Expired,
    WrongBinding,
    StalePolicy,
    Replayed,
    Malformed,
}

impl AssertionError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forged => "forged_assertion",
            Self::Expired => "expired_assertion",
            Self::WrongBinding => "wrong_binding",
            Self::StalePolicy => "stale_policy",
            Self::Replayed => "replayed_assertion",
            Self::Malformed => "malformed_assertion",
        }
    }

    pub fn http_status(self) -> u16 {
        match self {
            Self::Forged | Self::Expired | Self::Malformed => 401,
            Self::WrongBinding | Self::StalePolicy | Self::Replayed => 403,
        }
    }
}

#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, u64>>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn check_and_insert(&self, nonce: &str, expires_at_ms: u64, now_ms: u64) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.retain(|_, exp| *exp >= now_ms);
        if seen.contains_key(nonce) {
            return false;
        }
        seen.insert(nonce.to_string(), expires_at_ms);
        true
    }

    pub fn len(&self) -> usize {
        self.seen
            .lock()
            .map(|m| m.len())
            .unwrap_or_else(|p| p.into_inner().len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn verify_actor_assertion(
    secret: &[u8],
    assertion: &ActorAssertion,
    expected: &AssertionExpectation<'_>,
    now_ms: u64,
    replay: &ReplayCache,
) -> Result<(), AssertionError> {
    if assertion.schema_version != 1 {
        return Err(AssertionError::Malformed);
    }
    if assertion.signature.len() != 64
        || !assertion.signature.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(AssertionError::Forged);
    }
    let bytes = assertion.signing_bytes();
    let expected_sig = sign_hex(secret, &bytes);
    if !constant_time_eq(assertion.signature.as_bytes(), expected_sig.as_bytes()) {
        return Err(AssertionError::Forged);
    }
    if assertion.expires_at_ms <= assertion.issued_at_ms
        || assertion
            .expires_at_ms
            .saturating_sub(assertion.issued_at_ms)
            > MAX_ASSERTION_TTL_MS
    {
        return Err(AssertionError::Malformed);
    }
    if now_ms >= assertion.expires_at_ms || assertion.issued_at_ms > now_ms.saturating_add(1_000) {
        return Err(AssertionError::Expired);
    }
    if assertion.actor_id != expected.actor_id
        || assertion.permission != expected.permission
        || assertion.action_kind != expected.action_kind
        || assertion.target_fingerprint != expected.target_fingerprint
        || assertion.node_id.as_deref() != expected.node_id
        || assertion.server_id.as_deref() != expected.server_id
        || assertion.expected_revision != expected.expected_revision
        || assertion.request_id != expected.request_id
        || assertion.idempotency_key != expected.idempotency_key
    {
        return Err(AssertionError::WrongBinding);
    }
    if assertion.policy_version != expected.policy_version {
        return Err(AssertionError::StalePolicy);
    }
    if !replay.check_and_insert(&assertion.nonce, assertion.expires_at_ms, now_ms) {
        return Err(AssertionError::Replayed);
    }
    Ok(())
}

pub fn target_fingerprint(kind: ActionKind, target: &str, reason: Option<&str>) -> String {
    let canonical = format!(
        "{}\n{}\n{}\n{}",
        kind as u8 as u64,
        target,
        reason.unwrap_or(""),
        ""
    );
    sha256_hex(canonical.as_bytes())
}
