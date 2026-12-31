//! `.smod` manager: pinned catalog verification, static validation, snapshots and canary rollout.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::{self, ArchiveError, ArchiveLimits, StagingDir};
use crate::store::{make_uuidv7, now_ms, sha256_hex};
use crate::wire::ErrorCode;

pub const MAX_MOD_MANIFEST_BYTES: u64 = 64 * 1024;
pub const SUPPORTED_API: &str = "0.2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModsError {
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
}

impl ModsError {
    pub fn new(status: u16, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, ErrorCode::InvalidInput, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, ErrorCode::Conflict, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, ErrorCode::NotFound, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, ErrorCode::Forbidden, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, ErrorCode::Internal, message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(413, ErrorCode::PayloadTooLarge, message)
    }
}

impl From<ArchiveError> for ModsError {
    fn from(e: ArchiveError) -> Self {
        let code = match e.code() {
            "payload_too_large" => ErrorCode::PayloadTooLarge,
            "zip_bomb_rejected" => ErrorCode::CapExceeded,
            "cap_exceeded" => ErrorCode::CapExceeded,
            "io_error" => ErrorCode::Internal,
            _ => ErrorCode::InvalidInput,
        };
        Self::new(e.status(), code, e.message().to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModProvenance {
    Catalog,
    Untrusted,
}

impl ModProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Catalog => "catalog",
            Self::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModRecord {
    pub mod_id: String,
    pub manifest_id: String,
    pub name: String,
    pub version: String,
    pub api: String,
    pub side: String,
    pub capabilities: Vec<String>,
    pub provenance: ModProvenance,
    pub archive_sha256: String,
    pub native_artifact: String,
    pub enabled: bool,
    pub installed_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedMod {
    pub mod_id: String,
    pub version: String,
    pub archive_sha256: String,
    pub provenance: ModProvenance,
}

impl AppliedMod {
    fn from_record(r: &ModRecord) -> Self {
        Self {
            mod_id: r.mod_id.clone(),
            version: r.version.clone(),
            archive_sha256: r.archive_sha256.clone(),
            provenance: r.provenance,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServerModsState {
    pub server_id: String,
    pub mods: BTreeMap<String, ModRecord>,
    pub applied: BTreeMap<String, AppliedMod>,
}

impl ServerModsState {
    fn desired_active(&self) -> BTreeMap<String, AppliedMod> {
        self.mods
            .values()
            .filter(|m| m.enabled)
            .map(|m| (m.mod_id.clone(), AppliedMod::from_record(m)))
            .collect()
    }

    pub fn pending_restart(&self) -> bool {
        self.desired_active() != self.applied
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub server_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub mods: BTreeMap<String, ModRecord>,
    pub applied: BTreeMap<String, AppliedMod>,
    pub files: Vec<SnapshotFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub server_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub file_count: usize,
    pub mod_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RolloutStep {
    pub server_id: String,
    pub snapshot_id: String,
    pub status: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RolloutRecord {
    pub rollout_id: String,
    pub mod_id: String,
    pub archive_sha256: String,
    pub status: String,
    pub targets: Vec<String>,
    pub applied_targets: Vec<String>,
    pub failed_target: Option<String>,
    pub rolled_back: bool,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
    pub steps: Vec<RolloutStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerModsView {
    pub server_id: String,
    pub pending_restart: bool,
    pub installed: Vec<ModRecord>,
    pub desired: Vec<AppliedMod>,
    pub applied: Vec<AppliedMod>,
    pub snapshots: Vec<SnapshotSummary>,
    pub last_rollout: Option<RolloutRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntryView {
    pub id: String,
    pub canonical_id: String,
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub api: String,
    pub category: String,
    pub categories: Vec<String>,
    pub description: String,
    pub panel_snapshot: bool,
    pub installed: bool,
    pub installed_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    pub api: String,
    pub side: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub native: Option<NativeSection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSection {
    pub game: String,
    pub sunrise: String,
}

#[derive(Debug, Clone)]
pub struct ValidatedSmod {
    pub mod_id: String,
    pub manifest: ModManifest,
    pub native_artifact: String,
    pub archive_sha256: String,
    pub report: archive::ArchiveReport,
}

#[derive(Debug, Clone)]
pub struct ModPackage {
    pub mod_id: String,
    pub manifest: ModManifest,
    pub native_artifact: String,
    pub archive_sha256: String,
    pub provenance: ModProvenance,
    pub archive_bytes: Vec<u8>,
}

impl ModPackage {
    pub fn record(&self, enabled: bool, now: u64, existing: Option<&ModRecord>) -> ModRecord {
        ModRecord {
            mod_id: self.mod_id.clone(),
            manifest_id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            api: self.manifest.api.clone(),
            side: self.manifest.side.clone(),
            capabilities: self.manifest.capabilities.clone(),
            provenance: self.provenance,
            archive_sha256: self.archive_sha256.clone(),
            native_artifact: self.native_artifact.clone(),
            enabled,
            installed_at_ms: existing.map(|m| m.installed_at_ms).unwrap_or(now),
            updated_at_ms: now,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ModsPlan {
    Install {
        server_id: String,
        package: ModPackage,
        enabled: bool,
        snapshot_id: String,
        request_id: String,
        reason: String,
    },
    Toggle {
        server_id: String,
        mod_id: String,
        enabled: bool,
        snapshot_id: String,
        reason: String,
    },
    Remove {
        server_id: String,
        mod_id: String,
        snapshot_id: String,
        reason: String,
    },
    Rollback {
        server_id: String,
        target_snapshot_id: String,
        pre_snapshot_id: String,
        request_id: String,
        reason: String,
    },
    FleetRollout {
        package: ModPackage,
        targets: Vec<String>,
        snapshot_map: Vec<(String, String, String)>,
        rollout_id: String,
        reason: String,
    },
}

pub fn canonical_mod_id(id: &str) -> String {
    id.trim().replace('_', "-").to_ascii_lowercase()
}

pub fn validate_mod_id(id: &str) -> Result<String, ModsError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err(ModsError::invalid("invalid mod id"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(ModsError::invalid("invalid mod id characters"));
    }
    Ok(canonical_mod_id(trimmed))
}

pub fn validate_snapshot_id(snapshot_id: &str) -> Result<(), ModsError> {
    if snapshot_id.is_empty()
        || snapshot_id.len() > 64
        || !snapshot_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ModsError::invalid("invalid snapshot_id"));
    }
    Ok(())
}

pub fn validate_server_id(server_id: &str) -> Result<(), ModsError> {
    if server_id.is_empty()
        || server_id.len() > 64
        || !server_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ModsError::invalid("invalid server_id"));
    }
    Ok(())
}

pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, ModsError> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(ModsError::invalid("invalid base64 length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    pad += 1;
                    0
                }
                _ => return Err(ModsError::invalid("invalid base64 character")),
            };
        }
        if pad > 2 || (pad > 0 && chunk.iter().take(4).skip(4 - pad).any(|&b| b != b'=')) {
            return Err(ModsError::invalid("invalid base64 padding"));
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn decode_upload_b64(input: &str) -> Result<Vec<u8>, ModsError> {
    if input.len() as u64 > archive::MAX_COMPRESSED_BYTES / 3 * 4 + 16 {
        return Err(ModsError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    let bytes = decode_base64(input)?;
    if bytes.len() as u64 > archive::MAX_COMPRESSED_BYTES {
        return Err(ModsError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    Ok(bytes)
}

fn contains_wasm_indicator(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("[wasm]")
        || lower.contains("[[wasm]]")
        || lower.contains("show_wasm")
        || lower.contains("allow_wasm")
        || lower.contains("wasm32")
}

pub fn validate_smod_archive(bytes: &[u8]) -> Result<ValidatedSmod, ModsError> {
    let report = archive::validate_zip(bytes)?;
    let manifest_raw = archive::read_zip_entry(bytes, "sunrise-mod.toml", MAX_MOD_MANIFEST_BYTES)?;
    let manifest_text = String::from_utf8(manifest_raw)
        .map_err(|_| ModsError::invalid("sunrise-mod.toml is not UTF-8"))?;
    if contains_wasm_indicator(&manifest_text) {
        return Err(ModsError::invalid(
            "WASM indicators are not allowed in a native .smod",
        ));
    }
    for entry in &report.entries {
        let lower = entry.path.to_ascii_lowercase();
        if lower.ends_with(".wasm") || lower.contains("wasm32") {
            return Err(ModsError::invalid(
                "WASM artifacts are not allowed in .smod archives",
            ));
        }
    }
    let manifest: ModManifest = toml::from_str(&manifest_text)
        .map_err(|e| ModsError::invalid(format!("invalid sunrise-mod.toml: {e}")))?;
    if !matches!(manifest.side.as_str(), "server" | "both" | "universal") {
        return Err(ModsError::invalid(
            "manifest side must be \"server\", \"both\", or \"universal\"",
        ));
    }
    if manifest.api != SUPPORTED_API {
        return Err(ModsError::invalid(format!(
            "unsupported mod api {}; expected {}",
            manifest.api, SUPPORTED_API
        )));
    }
    let mod_id = validate_mod_id(&manifest.id)?;
    let native_artifact = report
        .entries
        .iter()
        .find(|e| {
            if e.is_dir {
                return false;
            }
            let lower = e.path.to_ascii_lowercase();
            lower.ends_with(".so") || lower.ends_with(".dylib") || lower.ends_with(".dll")
        })
        .map(|e| e.path.clone())
        .or_else(|| {
            let has_cargo = report
                .entries
                .iter()
                .any(|e| !e.is_dir && e.path == "Cargo.toml");
            if has_cargo && manifest.native.is_some() {
                Some("Cargo.toml".to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            ModsError::invalid(
                "missing native artifact (*.so/.dylib/.dll or Cargo.toml with [native])",
            )
        })?;
    Ok(ValidatedSmod {
        mod_id,
        manifest,
        native_artifact,
        archive_sha256: report.archive_sha256.clone(),
        report,
    })
}

pub fn build_package(
    bytes: Vec<u8>,
    provenance: ModProvenance,
) -> Result<(ValidatedSmod, ModPackage), ModsError> {
    if bytes.len() as u64 > archive::MAX_COMPRESSED_BYTES {
        return Err(ModsError::too_large(
            "archive exceeds the 64 MiB compressed cap",
        ));
    }
    let validated = validate_smod_archive(&bytes)?;
    let package = ModPackage {
        mod_id: validated.mod_id.clone(),
        manifest: validated.manifest.clone(),
        native_artifact: validated.native_artifact.clone(),
        archive_sha256: validated.archive_sha256.clone(),
        provenance,
        archive_bytes: bytes,
    };
    Ok((validated, package))
}

#[derive(Debug, Clone, Deserialize)]
struct CatalogPluginRaw {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    kind: String,
    sha256: String,
    #[serde(default)]
    api: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    panel_snapshot: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct CatalogRaw {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    plugins: Vec<CatalogPluginRaw>,
}

#[derive(Debug, Clone)]
pub struct CatalogPlugin {
    pub id: String,
    pub canonical_id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub sha256: String,
    pub api: String,
    pub summary: String,
    pub icon: String,
    pub download_url: Option<String>,
    pub mod_id: Option<String>,
    pub official: bool,
    pub category: String,
    pub categories: Vec<String>,
    pub description: String,
    pub panel_snapshot: bool,
}

impl CatalogPlugin {
    pub fn manifest_id(&self) -> &str {
        self.mod_id.as_deref().unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone)]
pub struct PinnedCatalog {
    pub schema_version: u32,
    pub plugins: Vec<CatalogPlugin>,
}

const BUILTIN_CATALOG: [(&str, &str, &str, &str, &str); 43] = [
    (
        "sunrise-coreprotect",
        "Sunrise CoreProtect",
        "0.2.0",
        "2cb6f193dbc699ff16fdb3e815c592ee90dad1e62612c201d96727172c130fd0",
        "0.2",
    ),
    (
        "sunrise-worldedit",
        "Sunrise WorldEdit",
        "0.1.0",
        "951cf5b24a9ffac4268525c2afe4d67174eaa01be7b328791a3e84d037ae09b2",
        "0.2",
    ),
    (
        "sunrise-worldguard",
        "Sunrise WorldGuard",
        "0.1.0",
        "57b9dc3b5eb1087411c7ef66f829738269e615377a897f0355c6699ac17edab6",
        "0.2",
    ),
    (
        "sunrise-essentials",
        "Sunrise Essentials",
        "0.1.0",
        "61fa4b638c31d9d3cbe96039a7ffbbc5dab973de21dd4239541fc5f7c71181a5",
        "0.2",
    ),
    (
        "sunrise-vault",
        "Sunrise Vault",
        "0.1.0",
        "7bcdd36f276360347a89682863fcf18260ff8e2fc71865cd1726a32c45524a73",
        "0.2",
    ),
    (
        "sunrise-claims",
        "Sunrise Claims",
        "0.1.0",
        "b4ea12fb8f8c3d1b8c3321b0066fd1794c6915b2830dc4f84c5ada2f84bb1604",
        "0.2",
    ),
    (
        "sunrise-tab",
        "Sunrise TAB",
        "0.1.0",
        "99b974066fe59f4f68b0a9782a73010ecb4d3bad9fc014ec1fcada67c40986f8",
        "0.2",
    ),
    (
        "sunrise-multiverse",
        "Sunrise Multiverse",
        "0.1.0",
        "f1bdfa86723fed47870f973394bc91c1babecc6a64ace6a2904c970aae119909",
        "0.2",
    ),
    (
        "sunrise-menus",
        "Sunrise Menus",
        "0.1.0",
        "99bdc6b2d2c872e1876061b7cf63028164f6b35fa9cbd83b3aa831f1e7240df8",
        "0.2",
    ),
    (
        "sunrise-papi",
        "Sunrise PAPI",
        "0.1.0",
        "bce9aca6db948e3d92c01ced3aa4ac97fc213196a9e71b3dc7afa8a5014c16bf",
        "0.2",
    ),
    (
        "sunrise-chunky",
        "Sunrise Chunky",
        "0.1.0",
        "50d0ae67e4b8c958220e2ce641184eb3714cec3144aaf00947ab7129db4e5dd0",
        "0.2",
    ),
    (
        "sunrise-perms",
        "Sunrise Perms",
        "0.1.0",
        "cd402cb80e21d71713092753976ffc862571e921ef3740609c9607a82a0094d5",
        "0.2",
    ),
    (
        "sunrise-moderation",
        "Sunrise Moderation",
        "0.1.0",
        "f354494347ebf64a2013afb3a6c28c45337ec3fd89ed2bbd5954c1375b34f7b3",
        "0.2",
    ),
    (
        "sunrise-spark",
        "Sunrise Spark",
        "0.2.0",
        "ba439bdabc299c52e3a38d8d2095cc581edc9ad6f787aeb7265158fdf1f0f599",
        "0.2",
    ),
    (
        "sunrise-chunkloaders",
        "Sunrise Chunkloaders",
        "0.1.1",
        "fd055da8155d9cdbc713f065ec546922a0ba0844982a28fec3282a53a5297a68",
        "0.2",
    ),
    (
        "sunrise-banitem",
        "Sunrise BanItem",
        "0.2.0",
        "e8a59ce2da88e7c20a8aa35695c644c696d6b274996d35d162ec4398a15e7775",
        "0.2",
    ),
    (
        "sunrise-clearlag",
        "Sunrise ClearLag",
        "0.2.0",
        "b7b6f6770ce65bdebcd198f19a32fbad01b64c233e31805b4bd2e65130e85df1",
        "0.2",
    ),
    (
        "sunrise-backups",
        "Sunrise Backups",
        "0.2.0",
        "d1e2ea438631b9056756fd0a956e6a0d142d26c38c41dabd6b296066ca147a1d",
        "0.2",
    ),
    (
        "sunrise-chat",
        "Sunrise Chat",
        "0.1.0",
        "145f9caa4e1e45e31b039bcb5e82465ba226015fbdd3d1bb149590faf6f2812d",
        "0.2",
    ),
    (
        "sunrise-watchtower",
        "Sunrise Watchtower",
        "0.1.0",
        "840360261e3a99e2ffd29e5fb72a82d52be8a3154ea68bfedc1565922ee370d3",
        "0.2",
    ),
    (
        "sunrise-market",
        "Sunrise Market",
        "0.1.0",
        "f413c71e95aecffe0a77ec2d2e7d8bd55100d2e1d987e22c39a854c484e5c23b",
        "0.2",
    ),
    (
        "sunrise-combatlog",
        "Sunrise CombatLog",
        "0.1.0",
        "b5e44fa6591e2fa7a717be24a4f71dfaa872e3ad1be18ba0ce7ee862e0d539b7",
        "0.2",
    ),
    (
        "sunrise-miningworlds",
        "Sunrise Mining Worlds",
        "0.1.0",
        "bfaf9fe74661c8a180a1c9db7701bd79f86b1849e408a376b26070a54e1d68dd",
        "0.2",
    ),
    (
        "sunrise-discord",
        "Sunrise Discord",
        "0.1.0",
        "ae49e69fe54c543b855d07fe2b0a56a46ff783d4fb4a1b7f1c640f3f4c754552",
        "0.2",
    ),
    (
        "sunrise-clans",
        "Sunrise Clans",
        "0.1.0",
        "20a67072b755bd2b3c89f7a1f6754676da9f218b6c6449d994b2202fe17edeb4",
        "0.2",
    ),
    (
        "sunrise-friends",
        "Sunrise Friends",
        "0.1.0",
        "e1bfaf993cedd103bd74743e8d22b56030afeabc52f5333d0bfc9a68dce7409e",
        "0.2",
    ),
    (
        "sunrise-mail",
        "Sunrise Mail",
        "0.1.0",
        "a968742f741cf902744fef4f3ae40649ee7cfe769a9dbef4307b55dd23c51dda",
        "0.2",
    ),
    (
        "sunrise-voting",
        "Sunrise Voting",
        "0.1.0",
        "4b5254d688100a2d1e874a5b7c605dbb016d8cdf064f349a8f4f3214ee7e3159",
        "0.2",
    ),
    (
        "sunrise-skills",
        "Sunrise Skills",
        "0.1.0",
        "34990f4238468e543995839c19163515094ff71f1d530b46bbedc687b5f885da",
        "0.2",
    ),
    (
        "sunrise-jobs",
        "Sunrise Jobs",
        "0.1.0",
        "0e9b2911063e0ca9c6587f2e19359984ad4e524c4328ee60f5ce6f9bb3b80f91",
        "0.2",
    ),
    (
        "sunrise-crates",
        "Sunrise Crates",
        "0.1.0",
        "dcaf9c53549638f0af88e766d6149d3d98878dc35df3c9402708c08a585d09ab",
        "0.2",
    ),
    (
        "sunrise-quests",
        "Sunrise Quests",
        "0.1.0",
        "898f3622d3854d1674fbb173d3a9e14ce22da5c8005e146e030ec741b6ef2a8f",
        "0.2",
    ),
    (
        "sunrise-chestshop",
        "Sunrise ChestShop",
        "0.1.0",
        "778c69c2b758aae2ec66126d17bf98e7105759018554a1bdc7b2e53a4c8cb46c",
        "0.2",
    ),
    (
        "sunrise-rtp",
        "Sunrise RTP",
        "0.1.0",
        "5cbdf3f65b75b31f5add415dd76d0f5a8f721db677195b5a03e5373c22772163",
        "0.2",
    ),
    (
        "sunrise-graves",
        "Sunrise Graves",
        "0.1.0",
        "e3bec3a0743ae8b7bd9911c136abb2408ab9e6f47e92fc01cd123cc64888ea33",
        "0.2",
    ),
    (
        "sunrise-backpacks",
        "Sunrise Backpacks",
        "0.1.0",
        "406ece7858f12d514a1e580b55187469f0b814fe0f6af3af69f5799f1cd27e3d",
        "0.2",
    ),
    (
        "sunrise-sleep",
        "Sunrise Sleep",
        "0.1.0",
        "5574dcfc3dcd86a31ad81a0372a58d01ec85773f584e961483f15aabc0612262",
        "0.2",
    ),
    (
        "sunrise-holograms",
        "Sunrise Holograms",
        "0.1.0",
        "0af3c0fb88050e9d2651b8cdeefae4ac1e3b46afa632baf48867fd86d08195ca",
        "0.2",
    ),
    (
        "sunrise-npcs",
        "Sunrise NPCs",
        "0.1.0",
        "07d4191cf669226ad83a78d705269e729c5e12c472bda441df09ba835bcb7223",
        "0.2",
    ),
    (
        "sunrise-tickets",
        "Sunrise Tickets",
        "0.1.0",
        "a25b802e30b7578c43f161bd8066c2a490711fc3e3026a2fcf6201bf8dfaca33",
        "0.2",
    ),
    (
        "sunrise-webmap",
        "Sunrise Webmap",
        "0.1.0",
        "e0c6b62c4396f068296f0f2ba0ae4a20135df8725a485aa380c4299aaff7d00c",
        "0.2",
    ),
    (
        "sunrise-anticheat",
        "Sunrise AntiCheat",
        "0.1.0",
        "ee7d842f9bb89ff306e1b5ae3001a30ed51e7a88242376e3020f6197085bb1f5",
        "0.2",
    ),
    (
        "sunrise-customitems",
        "Sunrise CustomItems",
        "0.1.0",
        "b06f4832772b8c2470174d7522a10a07f9fd8520d4f0cf62b6ebc3f9aaf11330",
        "0.2",
    ),
];

impl PinnedCatalog {
    pub fn builtin() -> Self {
        let plugins = BUILTIN_CATALOG
            .iter()
            .map(|(id, name, version, sha, api)| {
                let meta = crate::plugin_catalog::lookup(id);
                CatalogPlugin {
                    id: (*id).to_string(),
                    canonical_id: canonical_mod_id(id),
                    name: (*name).to_string(),
                    version: (*version).to_string(),
                    kind: "native-mod".to_string(),
                    sha256: (*sha).to_string(),
                    api: (*api).to_string(),
                    summary: meta.map(|m| m.description.to_string()).unwrap_or_default(),
                    icon: String::new(),
                    download_url: None,
                    mod_id: None,
                    official: false,
                    category: meta.map(|m| m.category.to_string()).unwrap_or_default(),
                    categories: meta
                        .map(|m| m.categories.iter().map(|c| (*c).to_string()).collect())
                        .unwrap_or_default(),
                    description: meta.map(|m| m.description.to_string()).unwrap_or_default(),
                    panel_snapshot: meta.is_some_and(|m| m.panel_snapshot),
                }
            })
            .collect();
        Self {
            schema_version: 1,
            plugins,
        }
    }

    pub fn load_from_str(raw: &str) -> Result<Self, ModsError> {
        let parsed: CatalogRaw = serde_json::from_str(raw)
            .map_err(|e| ModsError::invalid(format!("invalid catalog.json: {e}")))?;
        if parsed.schema_version != 0 && parsed.schema_version != 1 {
            return Err(ModsError::invalid("unsupported catalog schema_version"));
        }
        let mut plugins = Vec::new();
        let mut seen = HashSet::new();
        for p in parsed.plugins {
            let id = p.id.trim().to_string();
            if id.is_empty() {
                return Err(ModsError::invalid("catalog plugin id is empty"));
            }
            let canonical = validate_mod_id(&id)
                .map_err(|_| ModsError::invalid(format!("catalog plugin id is unsafe: {id}")))?;
            if !seen.insert(canonical.clone()) {
                return Err(ModsError::invalid(format!(
                    "duplicate catalog plugin id: {id}"
                )));
            }
            if !is_sha256_hex(&p.sha256) {
                return Err(ModsError::invalid(format!(
                    "catalog plugin {id} has invalid sha256"
                )));
            }
            let meta = crate::plugin_catalog::lookup(&id);
            let category = if p.category.trim().is_empty() {
                meta.map(|m| m.category.to_string()).unwrap_or_default()
            } else {
                p.category.trim().to_string()
            };
            let categories = if p.categories.is_empty() {
                meta.map(|m| m.categories.iter().map(|c| (*c).to_string()).collect())
                    .unwrap_or_else(|| {
                        if category.is_empty() {
                            Vec::new()
                        } else {
                            vec![category.clone()]
                        }
                    })
            } else {
                p.categories
            };
            let description = if p.description.trim().is_empty() {
                meta.map(|m| m.description.to_string()).unwrap_or_default()
            } else {
                p.description.trim().to_string()
            };
            let panel_snapshot = p.panel_snapshot || meta.is_some_and(|m| m.panel_snapshot);
            plugins.push(CatalogPlugin {
                id,
                canonical_id: canonical,
                name: if p.name.is_empty() {
                    p.id.clone()
                } else {
                    p.name
                },
                version: p.version,
                kind: if p.kind.is_empty() {
                    "mod".to_string()
                } else {
                    p.kind
                },
                sha256: p.sha256.to_ascii_lowercase(),
                api: if p.api.is_empty() {
                    SUPPORTED_API.to_string()
                } else {
                    p.api
                },
                summary: String::new(),
                icon: String::new(),
                download_url: None,
                mod_id: None,
                official: false,
                category,
                categories,
                description,
                panel_snapshot,
            });
        }
        Ok(Self {
            schema_version: 1,
            plugins,
        })
    }
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Badge tone+label derived from verified archive/manifest metadata, never filenames.
pub fn install_badge(native_artifact: &str) -> (&'static str, &'static str) {
    if native_artifact.eq_ignore_ascii_case("Cargo.toml") {
        ("warn", "Native Build Required")
    } else {
        ("ok", "1-Click Ready")
    }
}

pub fn catalog_badge(kind: &str) -> (&'static str, &'static str) {
    if kind.trim().eq_ignore_ascii_case("native-mod") {
        ("warn", "Native Build Required")
    } else {
        ("ok", "1-Click Ready")
    }
}

#[derive(Debug)]
pub struct ModsManager {
    server_root: PathBuf,
    canonical_root: Option<PathBuf>,
    server_dirs: HashMap<String, PathBuf>,
    catalog: PinnedCatalog,
    catalog_path: Option<PathBuf>,
    servers: HashMap<String, ServerModsState>,
    snapshots: HashMap<String, SnapshotRecord>,
    rollouts: Vec<RolloutRecord>,
    probe_failures: HashSet<String>,
}

impl Default for ModsManager {
    fn default() -> Self {
        Self {
            server_root: PathBuf::from("data/server"),
            canonical_root: None,
            server_dirs: HashMap::new(),
            catalog: PinnedCatalog::builtin(),
            catalog_path: None,
            servers: HashMap::new(),
            snapshots: HashMap::new(),
            rollouts: Vec::new(),
            probe_failures: HashSet::new(),
        }
    }
}

impl ModsManager {
    pub fn configure(&mut self, server_root: &Path) {
        self.server_root = server_root.to_path_buf();
        let _ = fs::create_dir_all(server_root);
        let canonical = fs::canonicalize(server_root).unwrap_or_else(|_| server_root.to_path_buf());
        self.canonical_root = Some(canonical.clone());
        self.reload_catalog();
        self.reload_from_disk();
    }

    pub fn configure_server_dirs(&mut self, server_dirs: HashMap<String, PathBuf>) {
        self.server_dirs = server_dirs;
    }

    pub fn set_catalog_path(&mut self, path: Option<PathBuf>) {
        self.catalog_path = path;
        self.reload_catalog();
    }

    pub fn catalog_path(&self) -> Option<&Path> {
        self.catalog_path.as_deref()
    }

    fn reload_catalog(&mut self) {
        let candidates: Vec<PathBuf> = if let Some(p) = &self.catalog_path {
            vec![p.clone()]
        } else {
            let data_parent = self
                .canonical_root
                .clone()
                .or_else(|| Some(self.server_root.clone()))
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_default();
            vec![
                PathBuf::from("catalog.json"),
                self.server_root.join("catalog.json"),
                data_parent.join("catalog.json"),
                data_parent.join("sunrise-plugins").join("catalog.json"),
                PathBuf::from("../sunrise-plugins/catalog.json"),
            ]
        };
        for candidate in candidates {
            if let Ok(raw) = fs::read_to_string(&candidate)
                && let Ok(catalog) = PinnedCatalog::load_from_str(&raw)
            {
                self.catalog = catalog;
                return;
            }
        }
        if self.catalog.plugins.is_empty() {
            self.catalog = PinnedCatalog::builtin();
        }
    }

    fn root(&self) -> PathBuf {
        self.canonical_root
            .clone()
            .unwrap_or_else(|| self.server_root.clone())
    }

    fn mods_root(&self) -> PathBuf {
        self.root().join("mods")
    }

    fn server_dir(&self, server_id: &str) -> PathBuf {
        self.mods_root().join(server_id)
    }

    fn files_dir(&self, server_id: &str) -> PathBuf {
        if let Some(dir) = self.server_dirs.get(server_id) {
            return dir.join("mods");
        }
        self.server_dir(server_id).join("files")
    }

    fn snapshots_dir(&self, server_id: &str) -> PathBuf {
        self.server_dir(server_id).join("snapshots")
    }

    fn staging_dir(&self, server_id: &str) -> PathBuf {
        self.server_dir(server_id).join("staging")
    }

    fn cache_dir(&self) -> PathBuf {
        self.mods_root().join("cache")
    }

    fn state(&self, server_id: &str) -> ServerModsState {
        self.servers
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| ServerModsState {
                server_id: server_id.to_string(),
                mods: BTreeMap::new(),
                applied: BTreeMap::new(),
            })
    }

    fn reload_from_disk(&mut self) {
        self.servers.clear();
        self.snapshots.clear();
        let root = self.mods_root();
        let Ok(entries) = fs::read_dir(&root) else {
            return;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(server_id) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if server_id == "cache" {
                continue;
            }
            let reg_path = dir.join("registry.json");
            if let Ok(raw) = fs::read_to_string(&reg_path)
                && let Ok(state) = serde_json::from_str::<ServerModsState>(&raw)
            {
                self.servers.insert(state.server_id.clone(), state);
            }
            let snaps = dir.join("snapshots");
            if let Ok(rd) = fs::read_dir(&snaps) {
                for snap_entry in rd.flatten() {
                    let manifest = snap_entry.path().join("manifest.json");
                    if let Ok(raw) = fs::read_to_string(&manifest)
                        && let Ok(record) = serde_json::from_str::<SnapshotRecord>(&raw)
                    {
                        self.snapshots.insert(record.snapshot_id.clone(), record);
                    }
                }
            }
        }
    }

    fn persist_registry(&self, state: &ServerModsState) -> Result<(), ModsError> {
        let dir = self.server_dir(&state.server_id);
        fs::create_dir_all(&dir).map_err(|e| ModsError::internal(e.to_string()))?;
        let tmp = dir.join(format!(".registry-{}-{}.tmp", std::process::id(), now_ms()));
        let raw =
            serde_json::to_vec_pretty(state).map_err(|e| ModsError::internal(e.to_string()))?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| ModsError::internal(e.to_string()))?;
        f.write_all(&raw)
            .map_err(|e| ModsError::internal(e.to_string()))?;
        f.flush().map_err(|e| ModsError::internal(e.to_string()))?;
        let final_path = dir.join("registry.json");
        fs::rename(&tmp, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ModsError::internal(e.to_string())
        })
    }

    fn resolve_disk_mod_id(&self, stem: &str) -> String {
        let canonical = canonical_mod_id(stem);
        if self
            .catalog
            .plugins
            .iter()
            .any(|p| p.canonical_id == canonical)
        {
            return canonical;
        }
        let mut candidates: Vec<&CatalogPlugin> = self.catalog.plugins.iter().collect();
        candidates.sort_by_key(|p| std::cmp::Reverse(p.canonical_id.len()));
        for plugin in candidates {
            let Some(rest) = canonical.strip_prefix(&plugin.canonical_id) else {
                continue;
            };
            let Some(rest) = rest.strip_prefix('-') else {
                continue;
            };
            let version_like = rest.chars().next().is_some_and(|c| c.is_ascii_digit())
                || rest
                    .strip_prefix('v')
                    .and_then(|r| r.chars().next())
                    .is_some_and(|c| c.is_ascii_digit());
            if version_like {
                return plugin.canonical_id.clone();
            }
        }
        canonical
    }

    /// `.smod` files physically installed in `<server_dir>/sunrise-mods` or
    /// `<server_dir>/mods`, mapped to catalog ids. Symlinks and escaping paths
    /// are skipped; the registry remains authoritative when present.
    pub fn disk_installed_smods(&self, server_id: &str) -> Vec<ModRecord> {
        let Some(server_dir) = self.server_dirs.get(server_id) else {
            return Vec::new();
        };
        let Ok(server_canon) = fs::canonicalize(server_dir) else {
            return Vec::new();
        };
        let mut records: BTreeMap<String, ModRecord> = BTreeMap::new();
        for sub in ["sunrise-mods", "mods"] {
            let dir = server_canon.join(sub);
            let Ok(md) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if md.file_type().is_symlink() || !md.is_dir() {
                continue;
            }
            let Ok(dir_canon) = fs::canonicalize(&dir) else {
                continue;
            };
            if !dir_canon.starts_with(&server_canon) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir_canon) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(md) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if md.file_type().is_symlink() || !md.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.to_ascii_lowercase().ends_with(".smod") || name.len() <= 5 {
                    continue;
                }
                let stem = &name[..name.len() - 5];
                let Ok(validated) = validate_mod_id(stem) else {
                    continue;
                };
                let mod_id = self.resolve_disk_mod_id(&validated);
                if records.contains_key(&mod_id) {
                    continue;
                }
                let Ok(canon) = fs::canonicalize(&path) else {
                    continue;
                };
                if !canon.starts_with(&dir_canon) {
                    continue;
                }
                let catalog = self
                    .catalog
                    .plugins
                    .iter()
                    .find(|p| p.canonical_id == mod_id);
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                records.insert(
                    mod_id.clone(),
                    ModRecord {
                        mod_id: mod_id.clone(),
                        manifest_id: mod_id.clone(),
                        name: catalog
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| mod_id.clone()),
                        version: catalog
                            .map(|p| p.version.clone())
                            .unwrap_or_else(|| "installed".into()),
                        api: catalog
                            .map(|p| p.api.clone())
                            .unwrap_or_else(|| SUPPORTED_API.into()),
                        side: "server".into(),
                        capabilities: Vec::new(),
                        provenance: if catalog.is_some() {
                            ModProvenance::Catalog
                        } else {
                            ModProvenance::Untrusted
                        },
                        archive_sha256: catalog.map(|p| p.sha256.clone()).unwrap_or_default(),
                        native_artifact: "disk".into(),
                        enabled: true,
                        installed_at_ms: mtime,
                        updated_at_ms: mtime,
                    },
                );
            }
        }
        records.into_values().collect()
    }

    pub fn catalog_entries(&self) -> Vec<CatalogEntryView> {
        let installed: HashSet<String> = self
            .servers
            .values()
            .flat_map(|s| s.mods.keys().cloned())
            .collect();
        let disk: HashMap<String, HashSet<String>> = self
            .server_dirs
            .keys()
            .map(|sid| {
                (
                    sid.clone(),
                    self.disk_installed_smods(sid)
                        .into_iter()
                        .map(|m| m.mod_id)
                        .collect(),
                )
            })
            .collect();
        self.catalog
            .plugins
            .iter()
            .map(|p| {
                let mut installed_servers: Vec<String> = self
                    .servers
                    .iter()
                    .filter(|(_, s)| s.mods.contains_key(&p.canonical_id))
                    .map(|(sid, _)| sid.clone())
                    .collect();
                for (sid, ids) in &disk {
                    if ids.contains(&p.canonical_id) && !installed_servers.contains(sid) {
                        installed_servers.push(sid.clone());
                    }
                }
                installed_servers.sort();
                let disk_installed = disk.values().any(|ids| ids.contains(&p.canonical_id));
                CatalogEntryView {
                    id: p.id.clone(),
                    canonical_id: p.canonical_id.clone(),
                    name: p.name.clone(),
                    version: p.version.clone(),
                    sha256: p.sha256.clone(),
                    api: p.api.clone(),
                    category: p.category.clone(),
                    categories: p.categories.clone(),
                    description: p.description.clone(),
                    panel_snapshot: p.panel_snapshot,
                    installed: installed.contains(&p.canonical_id) || disk_installed,
                    installed_servers,
                }
            })
            .collect()
    }

    pub fn catalog_plugin(&self, mod_id: &str) -> Option<CatalogPlugin> {
        let canonical = canonical_mod_id(mod_id);
        self.catalog
            .plugins
            .iter()
            .find(|p| p.canonical_id == canonical)
            .cloned()
    }

    pub fn verify_catalog_entry(
        &self,
        mod_id: &str,
        requested_sha: &str,
    ) -> Result<CatalogPlugin, ModsError> {
        let canonical = canonical_mod_id(mod_id);
        let plugin = self
            .catalog
            .plugins
            .iter()
            .find(|p| p.canonical_id == canonical)
            .ok_or_else(|| {
                ModsError::invalid(format!("mod {mod_id} is not in the pinned catalog"))
            })?;
        if !is_sha256_hex(requested_sha) {
            return Err(ModsError::invalid("sha256 must be an exact 64-hex digest"));
        }
        if !plugin.sha256.eq_ignore_ascii_case(requested_sha) {
            return Err(ModsError::invalid(format!(
                "catalog sha256 mismatch for {mod_id}"
            )));
        }
        Ok(plugin.clone())
    }

    pub fn load_catalog_artifact(
        &self,
        plugin: &CatalogPlugin,
        requested_sha: &str,
        provided: Option<&[u8]>,
    ) -> Result<Vec<u8>, ModsError> {
        if let Some(bytes) = provided {
            if bytes.len() as u64 > archive::MAX_COMPRESSED_BYTES {
                return Err(ModsError::too_large("archive exceeds compressed cap"));
            }
            let actual = sha256_hex(bytes);
            if actual != requested_sha.to_ascii_lowercase() {
                return Err(ModsError::invalid(
                    "artifact sha256 does not match requested catalog digest",
                ));
            }
            return Ok(bytes.to_vec());
        }
        let safe_id = validate_mod_id(&plugin.id)?;
        let safe_version = if plugin.version.trim().is_empty() {
            "0".to_string()
        } else {
            validate_mod_id(&plugin.version)?
        };
        let dir = self.cache_dir();
        match fs::symlink_metadata(&dir) {
            Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
                return Err(ModsError::conflict(
                    "mod cache directory must be a real directory",
                ));
            }
            Ok(_) => {}
            Err(_) => {
                fs::create_dir_all(&dir).map_err(|e| ModsError::internal(e.to_string()))?;
            }
        }
        let canonical_dir =
            fs::canonicalize(&dir).map_err(|e| ModsError::internal(e.to_string()))?;
        let candidates = [
            format!("{}.smod", requested_sha.to_ascii_lowercase()),
            format!("{}.smod", safe_id),
            format!("{}-{}.smod", safe_id, safe_version),
            format!("{}.smod", plugin.canonical_id),
            format!("{}-{}.smod", plugin.canonical_id, safe_version),
        ];
        for name in &candidates {
            if name.contains('/') || name.contains('\\') || name.contains("..") {
                return Err(ModsError::invalid("unsafe catalog artifact cache name"));
            }
            let path = dir.join(name);
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            if md.file_type().is_symlink() || !md.file_type().is_file() {
                return Err(ModsError::conflict(
                    "catalog artifact cache entry must be a regular file",
                ));
            }
            let canonical_path =
                fs::canonicalize(&path).map_err(|e| ModsError::internal(e.to_string()))?;
            if !canonical_path.starts_with(&canonical_dir) {
                return Err(ModsError::invalid(
                    "catalog artifact escaped the mod cache directory",
                ));
            }
            let meta =
                fs::metadata(&canonical_path).map_err(|e| ModsError::internal(e.to_string()))?;
            if meta.len() > archive::MAX_COMPRESSED_BYTES {
                return Err(ModsError::too_large(
                    "catalog artifact exceeds compressed cap",
                ));
            }
            let bytes =
                fs::read(&canonical_path).map_err(|e| ModsError::internal(e.to_string()))?;
            let actual = sha256_hex(&bytes);
            if actual != requested_sha.to_ascii_lowercase() {
                return Err(ModsError::invalid("catalog artifact sha256 mismatch"));
            }
            return Ok(bytes);
        }
        Err(ModsError::not_found(
            "catalog artifact bytes not available in local mod cache",
        ))
    }

    pub fn global_installed(&self) -> Vec<(String, ModRecord)> {
        let mut out = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for (server_id, state) in &self.servers {
            for record in state.mods.values() {
                seen.insert((server_id.clone(), record.mod_id.clone()));
                out.push((server_id.clone(), record.clone()));
            }
        }
        for server_id in self.server_dirs.keys() {
            for record in self.disk_installed_smods(server_id) {
                if seen.insert((server_id.clone(), record.mod_id.clone())) {
                    out.push((server_id.clone(), record));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.mod_id.cmp(&b.1.mod_id)));
        out
    }

    pub fn server_state(&self, server_id: &str) -> ServerModsState {
        self.state(server_id)
    }

    pub fn installed_mod(&self, server_id: &str, mod_id: &str) -> Option<ModRecord> {
        let canonical = canonical_mod_id(mod_id);
        self.servers
            .get(server_id)
            .and_then(|s| s.mods.get(&canonical).cloned())
    }

    pub fn pending_restart(&self, server_id: &str) -> bool {
        self.servers
            .get(server_id)
            .map(|s| s.pending_restart())
            .unwrap_or(false)
    }

    pub fn snapshots_for(&self, server_id: &str) -> Vec<SnapshotSummary> {
        let mut out: Vec<SnapshotSummary> = self
            .snapshots
            .values()
            .filter(|s| s.server_id == server_id)
            .map(|s| SnapshotSummary {
                snapshot_id: s.snapshot_id.clone(),
                server_id: s.server_id.clone(),
                created_at_ms: s.created_at_ms,
                reason: s.reason.clone(),
                file_count: s.files.len(),
                mod_count: s.mods.len(),
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        out
    }

    pub fn server_view(&self, server_id: &str) -> ServerModsView {
        let state = self.state(server_id);
        let mut installed: Vec<ModRecord> = state.mods.values().cloned().collect();
        for disk in self.disk_installed_smods(server_id) {
            if !installed.iter().any(|m| m.mod_id == disk.mod_id) {
                installed.push(disk);
            }
        }
        installed.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
        let desired: Vec<AppliedMod> = state.desired_active().into_values().collect();
        let applied: Vec<AppliedMod> = state.applied.values().cloned().collect();
        let last_rollout = self
            .rollouts
            .iter()
            .rev()
            .find(|r| r.targets.iter().any(|t| t == server_id))
            .cloned();
        ServerModsView {
            server_id: server_id.to_string(),
            pending_restart: state.pending_restart(),
            installed,
            desired,
            applied,
            snapshots: self.snapshots_for(server_id),
            last_rollout,
        }
    }

    pub fn latest_rollout(&self) -> Option<RolloutRecord> {
        self.rollouts.last().cloned()
    }

    pub fn set_probe_failure(&mut self, server_id: &str, fail: bool) {
        if fail {
            self.probe_failures.insert(server_id.to_string());
        } else {
            self.probe_failures.remove(server_id);
        }
    }

    pub fn probe_ok(&self, server_id: &str) -> bool {
        !self.probe_failures.contains(server_id)
    }

    pub fn report_applied_mods(&mut self, server_id: &str, reported: &[String]) -> bool {
        let state = self.state(server_id);
        let desired = state.desired_active();
        let mut matched: BTreeMap<String, AppliedMod> = BTreeMap::new();
        for token in reported {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (id_part, sha_part) = match trimmed.split_once('@') {
                Some((a, b)) => (a, Some(b)),
                None => (trimmed, None),
            };
            let canonical = canonical_mod_id(id_part);
            let Some(desired_mod) = desired.get(&canonical) else {
                return false;
            };
            if let Some(sha) = sha_part
                && sha.to_ascii_lowercase() != desired_mod.archive_sha256
            {
                return false;
            }
            matched.insert(canonical, desired_mod.clone());
        }
        if matched != desired {
            return false;
        }
        let mut updated = state;
        updated.applied = desired;
        let _ = self.persist_registry(&updated);
        self.servers.insert(server_id.to_string(), updated);
        true
    }

    pub fn report_all_applied(&mut self, server_id: &str) -> bool {
        let ids: Vec<String> = self
            .state(server_id)
            .desired_active()
            .keys()
            .cloned()
            .collect();
        self.report_applied_mods(server_id, &ids)
    }

    fn collect_files(&self, server_id: &str) -> Result<Vec<(String, PathBuf)>, ModsError> {
        let root = self.files_dir(server_id);
        let mut out = Vec::new();
        if !root.exists() {
            return Ok(out);
        }
        collect_files_recursive(&root, &root, &mut out)
            .map_err(|e| ModsError::internal(e.to_string()))?;
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn create_snapshot(
        &mut self,
        server_id: &str,
        snapshot_id: &str,
        reason: &str,
        now: u64,
    ) -> Result<SnapshotRecord, ModsError> {
        validate_server_id(server_id)?;
        validate_snapshot_id(snapshot_id)?;
        let state = self.state(server_id);
        let snap_dir = self.snapshots_dir(server_id).join(snapshot_id);
        fs::create_dir_all(&snap_dir).map_err(|e| ModsError::internal(e.to_string()))?;
        let files_root = snap_dir.join("files");
        fs::create_dir_all(&files_root).map_err(|e| ModsError::internal(e.to_string()))?;
        let mut files = Vec::new();
        for (rel, path) in self.collect_files(server_id)? {
            let bytes = fs::read(&path).map_err(|e| ModsError::internal(e.to_string()))?;
            let sha = sha256_hex(&bytes);
            let dest = files_root.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| ModsError::internal(e.to_string()))?;
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(|e| ModsError::internal(e.to_string()))?;
            f.write_all(&bytes)
                .map_err(|e| ModsError::internal(e.to_string()))?;
            f.flush().map_err(|e| ModsError::internal(e.to_string()))?;
            files.push(SnapshotFile {
                path: rel,
                size_bytes: bytes.len() as u64,
                sha256: sha,
            });
        }
        let record = SnapshotRecord {
            snapshot_id: snapshot_id.to_string(),
            server_id: server_id.to_string(),
            created_at_ms: now,
            reason: reason.to_string(),
            mods: state.mods.clone(),
            applied: state.applied.clone(),
            files,
        };
        let raw =
            serde_json::to_vec_pretty(&record).map_err(|e| ModsError::internal(e.to_string()))?;
        let manifest = snap_dir.join("manifest.json");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&manifest)
            .map_err(|e| ModsError::internal(e.to_string()))?;
        f.write_all(&raw)
            .map_err(|e| ModsError::internal(e.to_string()))?;
        f.flush().map_err(|e| ModsError::internal(e.to_string()))?;
        self.snapshots
            .insert(snapshot_id.to_string(), record.clone());
        Ok(record)
    }

    pub fn verify_snapshot(
        &self,
        server_id: &str,
        snapshot_id: &str,
    ) -> Result<SnapshotRecord, ModsError> {
        validate_server_id(server_id)?;
        validate_snapshot_id(snapshot_id)?;
        let manifest_path = self
            .snapshots_dir(server_id)
            .join(snapshot_id)
            .join("manifest.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|_| ModsError::not_found("snapshot not found"))?;
        let record: SnapshotRecord = serde_json::from_str(&raw)
            .map_err(|_| ModsError::conflict("snapshot manifest is corrupt"))?;
        if record.server_id != server_id || record.snapshot_id != snapshot_id {
            return Err(ModsError::conflict(
                "snapshot does not belong to this server",
            ));
        }
        let snap_files = self
            .snapshots_dir(server_id)
            .join(snapshot_id)
            .join("files");
        for file in &record.files {
            let rel = crate::files::FileJail::validate_relative(&file.path)
                .map_err(|_| ModsError::conflict("snapshot path is invalid"))?;
            if rel.is_empty() {
                return Err(ModsError::conflict("snapshot path is empty"));
            }
            let path = snap_files.join(&file.path);
            let bytes =
                fs::read(&path).map_err(|_| ModsError::conflict("snapshot file is missing"))?;
            if bytes.len() as u64 != file.size_bytes || sha256_hex(&bytes) != file.sha256 {
                return Err(ModsError::conflict(
                    "rollback snapshot bytes failed SHA-256 verification",
                ));
            }
        }
        Ok(record)
    }

    fn restore_snapshot_internal(
        &mut self,
        server_id: &str,
        snapshot_id: &str,
        request_id: &str,
        now: u64,
    ) -> Result<(), ModsError> {
        validate_server_id(server_id)?;
        validate_snapshot_id(snapshot_id)?;
        let record = self.verify_snapshot(server_id, snapshot_id)?;
        let snap_files = self
            .snapshots_dir(server_id)
            .join(snapshot_id)
            .join("files");
        let staging_root = self.staging_dir(server_id);
        let staging = StagingDir::create(&staging_root, request_id).map_err(ModsError::from)?;
        for file in &record.files {
            let bytes = fs::read(snap_files.join(&file.path))
                .map_err(|_| ModsError::conflict("snapshot file is missing"))?;
            if bytes.len() as u64 != file.size_bytes || sha256_hex(&bytes) != file.sha256 {
                return Err(ModsError::conflict(
                    "rollback snapshot bytes failed SHA-256 verification",
                ));
            }
            staging
                .write_new(&file.path, &bytes)
                .map_err(ModsError::from)?;
        }
        let final_files = self.files_dir(server_id);
        if let Some(parent) = final_files.parent() {
            fs::create_dir_all(parent).map_err(|e| ModsError::internal(e.to_string()))?;
        }
        staging
            .commit_dir_swap(&final_files)
            .map_err(ModsError::from)?;
        let mut state = ServerModsState {
            server_id: server_id.to_string(),
            mods: record.mods.clone(),
            applied: record.applied.clone(),
        };
        state.server_id = server_id.to_string();
        self.persist_registry(&state)?;
        self.servers.insert(server_id.to_string(), state);
        let _ = now;
        Ok(())
    }

    pub fn apply_plan(&mut self, plan: &ModsPlan) -> Result<ValueOutcome, ModsError> {
        let now = now_ms();
        match plan {
            ModsPlan::Install {
                server_id,
                package,
                enabled,
                snapshot_id,
                request_id,
                reason,
            } => {
                validate_server_id(server_id)?;
                let state = self.state(server_id);
                let existing = state.mods.get(&package.mod_id);
                self.create_snapshot(server_id, snapshot_id, reason, now)?;
                let staging_root = self.staging_dir(server_id);
                let staging =
                    StagingDir::create(&staging_root, request_id).map_err(ModsError::from)?;
                archive::extract_zip_with_limits(
                    &package.archive_bytes,
                    staging.path(),
                    &ArchiveLimits::default(),
                )?;
                let final_dir = self.files_dir(server_id).join(&package.mod_id);
                if let Some(parent) = final_dir.parent() {
                    fs::create_dir_all(parent).map_err(|e| ModsError::internal(e.to_string()))?;
                }
                staging
                    .commit_dir_swap(&final_dir)
                    .map_err(ModsError::from)?;
                let record = package.record(*enabled, now, existing);
                let mut updated = state;
                updated.mods.insert(record.mod_id.clone(), record.clone());
                self.persist_registry(&updated)?;
                self.servers.insert(server_id.clone(), updated);
                Ok(ValueOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    mod_record: Some(record),
                    pending_restart: self.pending_restart(server_id),
                    ..Default::default()
                })
            }
            ModsPlan::Toggle {
                server_id,
                mod_id,
                enabled,
                snapshot_id,
                reason,
            } => {
                validate_server_id(server_id)?;
                let canonical = canonical_mod_id(mod_id);
                let state = self.state(server_id);
                if !state.mods.contains_key(&canonical) {
                    return Err(ModsError::not_found("mod is not installed"));
                }
                self.create_snapshot(server_id, snapshot_id, reason, now)?;
                let mut updated = state;
                let Some(record) = updated.mods.get_mut(&canonical) else {
                    return Err(ModsError::not_found("mod is not installed"));
                };
                record.enabled = *enabled;
                record.updated_at_ms = now;
                let out_record = record.clone();
                self.persist_registry(&updated)?;
                self.servers.insert(server_id.clone(), updated);
                Ok(ValueOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    mod_record: Some(out_record),
                    pending_restart: self.pending_restart(server_id),
                    ..Default::default()
                })
            }
            ModsPlan::Remove {
                server_id,
                mod_id,
                snapshot_id,
                reason,
            } => {
                validate_server_id(server_id)?;
                let canonical = canonical_mod_id(mod_id);
                let state = self.state(server_id);
                if !state.mods.contains_key(&canonical) {
                    return Err(ModsError::not_found("mod is not installed"));
                }
                self.create_snapshot(server_id, snapshot_id, reason, now)?;
                let mod_dir = self.files_dir(server_id).join(&canonical);
                if mod_dir.exists() {
                    fs::remove_dir_all(&mod_dir).map_err(|e| ModsError::internal(e.to_string()))?;
                }
                let mut updated = state;
                updated.mods.remove(&canonical);
                self.persist_registry(&updated)?;
                self.servers.insert(server_id.clone(), updated);
                Ok(ValueOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    pending_restart: self.pending_restart(server_id),
                    ..Default::default()
                })
            }
            ModsPlan::Rollback {
                server_id,
                target_snapshot_id,
                pre_snapshot_id,
                request_id,
                reason,
            } => {
                validate_server_id(server_id)?;
                let _ = self.verify_snapshot(server_id, target_snapshot_id)?;
                self.create_snapshot(server_id, pre_snapshot_id, reason, now)?;
                self.restore_snapshot_internal(server_id, target_snapshot_id, request_id, now)?;
                Ok(ValueOutcome {
                    snapshot_id: Some(pre_snapshot_id.clone()),
                    restored_snapshot_id: Some(target_snapshot_id.clone()),
                    pending_restart: self.pending_restart(server_id),
                    ..Default::default()
                })
            }
            ModsPlan::FleetRollout {
                package,
                targets,
                snapshot_map,
                rollout_id,
                reason,
            } => self.apply_fleet_rollout(package, targets, snapshot_map, rollout_id, reason, now),
        }
    }

    fn apply_fleet_rollout(
        &mut self,
        package: &ModPackage,
        targets: &[String],
        snapshot_map: &[(String, String, String)],
        rollout_id: &str,
        reason: &str,
        now: u64,
    ) -> Result<ValueOutcome, ModsError> {
        if targets.is_empty() {
            return Err(ModsError::invalid(
                "fleet rollout requires at least one target",
            ));
        }
        let mut rollout = RolloutRecord {
            rollout_id: rollout_id.to_string(),
            mod_id: package.mod_id.clone(),
            archive_sha256: package.archive_sha256.clone(),
            status: "running".to_string(),
            targets: targets.to_vec(),
            applied_targets: Vec::new(),
            failed_target: None,
            rolled_back: false,
            started_at_ms: now,
            finished_at_ms: 0,
            steps: Vec::new(),
        };
        let mut applied_servers: Vec<(String, String)> = Vec::new();
        for target in targets {
            let Some((_, snapshot_id, request_id)) =
                snapshot_map.iter().find(|(s, _, _)| s == target)
            else {
                return Err(ModsError::internal("missing rollout snapshot plan"));
            };
            let state = self.state(target);
            let existing = state.mods.get(&package.mod_id);
            if let Err(e) = self.create_snapshot(target, snapshot_id, reason, now) {
                rollout.status = "aborted".into();
                rollout.failed_target = Some(target.clone());
                rollout.finished_at_ms = now_ms();
                rollout.steps.push(RolloutStep {
                    server_id: target.clone(),
                    snapshot_id: snapshot_id.clone(),
                    status: "failed".into(),
                    detail: Some(e.message.clone()),
                });
                self.rollouts.push(rollout);
                return Err(e);
            }
            let staging_root = self.staging_dir(target);
            let staging_res = StagingDir::create(&staging_root, request_id)
                .map_err(ModsError::from)
                .and_then(|staging| {
                    archive::extract_zip_with_limits(
                        &package.archive_bytes,
                        staging.path(),
                        &ArchiveLimits::default(),
                    )?;
                    let final_dir = self.files_dir(target).join(&package.mod_id);
                    if let Some(parent) = final_dir.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| ModsError::internal(e.to_string()))?;
                    }
                    staging.commit_dir_swap(&final_dir).map_err(ModsError::from)
                });
            if let Err(e) = staging_res {
                rollout.status = "aborted".into();
                rollout.failed_target = Some(target.clone());
                rollout.rolled_back = true;
                rollout.finished_at_ms = now_ms();
                self.rollbacks_abort(&mut rollout, &applied_servers, request_id, now);
                self.rollouts.push(rollout);
                return Err(e);
            }
            let record = package.record(true, now, existing);
            let mut updated = state;
            updated.mods.insert(record.mod_id.clone(), record.clone());
            if let Err(e) = self.persist_registry(&updated) {
                rollout.status = "aborted".into();
                rollout.failed_target = Some(target.clone());
                rollout.finished_at_ms = now_ms();
                self.rollbacks_abort(&mut rollout, &applied_servers, request_id, now);
                self.rollouts.push(rollout);
                return Err(e);
            }
            self.servers.insert(target.clone(), updated);
            applied_servers.push((target.clone(), snapshot_id.clone()));
            rollout.applied_targets.push(target.clone());
            rollout.steps.push(RolloutStep {
                server_id: target.clone(),
                snapshot_id: snapshot_id.clone(),
                status: "applied".into(),
                detail: None,
            });
            if !self.probe_ok(target) {
                rollout.status = "aborted".into();
                rollout.failed_target = Some(target.clone());
                rollout.steps.push(RolloutStep {
                    server_id: target.clone(),
                    snapshot_id: snapshot_id.clone(),
                    status: "probe_failed".into(),
                    detail: Some("health probe failed".into()),
                });
                self.rollbacks_abort(&mut rollout, &applied_servers, request_id, now);
                self.rollouts.push(rollout);
                return Err(ModsError::conflict(
                    "rollout aborted: health probe failed; affected targets rolled back",
                ));
            }
        }
        rollout.status = "completed".into();
        rollout.finished_at_ms = now_ms();
        let applied_targets = rollout.applied_targets.clone();
        self.rollouts.push(rollout);
        Ok(ValueOutcome {
            rollout_id: Some(rollout_id.to_string()),
            applied_targets,
            pending_restart: true,
            ..Default::default()
        })
    }

    fn rollbacks_abort(
        &mut self,
        rollout: &mut RolloutRecord,
        applied_servers: &[(String, String)],
        request_id: &str,
        now: u64,
    ) {
        for (server_id, snapshot_id) in applied_servers.iter().rev() {
            let rollback_request = format!("{request_id}-rb-{server_id}");
            match self.restore_snapshot_internal(server_id, snapshot_id, &rollback_request, now) {
                Ok(()) => {
                    rollout.rolled_back = true;
                    rollout.steps.push(RolloutStep {
                        server_id: server_id.clone(),
                        snapshot_id: snapshot_id.clone(),
                        status: "rolled_back".into(),
                        detail: None,
                    });
                }
                Err(e) => {
                    rollout.steps.push(RolloutStep {
                        server_id: server_id.clone(),
                        snapshot_id: snapshot_id.clone(),
                        status: "rollback_failed".into(),
                        detail: Some(e.message),
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ValueOutcome {
    pub snapshot_id: Option<String>,
    pub restored_snapshot_id: Option<String>,
    pub mod_record: Option<ModRecord>,
    pub pending_restart: bool,
    pub rollout_id: Option<String>,
    pub applied_targets: Vec<String>,
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .ok()
            .and_then(|p| p.to_str())
            .unwrap_or_default()
            .replace('\\', "/");
        if entry.file_type()?.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if entry.file_type()?.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

pub fn new_snapshot_id(now: u64) -> String {
    format!("snap-{}", make_uuidv7(now))
}

pub fn new_rollout_id(now: u64) -> String {
    format!("rollout-{}", make_uuidv7(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_mod_id_rejects_dot_segments_and_traversal() {
        for bad in [".", "..", ".hidden", "mod.", "a..b", "../evil", ""] {
            assert!(validate_mod_id(bad).is_err(), "expected err for {bad:?}");
        }
        assert_eq!(
            validate_mod_id("sunrise_clearlag").unwrap(),
            "sunrise-clearlag"
        );
        assert_eq!(
            validate_mod_id("com.example.mod").unwrap(),
            "com.example.mod"
        );
    }

    #[test]
    fn validate_snapshot_id_rejects_traversal_and_verify_snapshot_blocks_escape() {
        for bad in [
            "",
            ".",
            "..",
            "../files/evil",
            "snap/1",
            "snap\\1",
            "snap.1",
        ] {
            assert!(
                validate_snapshot_id(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
        assert!(validate_snapshot_id("snap-01941234_abcd").is_ok());

        let tmp = std::env::temp_dir().join(format!(
            "sunrise-mods-f4-{}",
            make_uuidv7(1_700_000_000_000)
        ));
        let mut mgr = ModsManager::default();
        mgr.configure(&tmp);
        let err = mgr.verify_snapshot("srv-1", "../files/evil").unwrap_err();
        assert!(err.message.contains("invalid snapshot_id"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
