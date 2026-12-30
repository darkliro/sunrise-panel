//! Official Sunrise Mods live catalog client, SSRF-pinned icon proxy and cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::mods::{self, PinnedCatalog};
use crate::resourcepacks;
use crate::store::{now_ms, sha256_hex};

pub const CATALOG_INDEX_URL: &str = "https://sunrise-org.github.io/sunrise-mods/v2/index.json";
pub const CATALOG_BASE_URL: &str = "https://sunrise-org.github.io/sunrise-mods/v2/";
pub const CATALOG_HOST: &str = "sunrise-org.github.io";
pub const CATALOG_DOWNLOAD_HOSTS: [&str; 4] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "sunrise-org.github.io",
];
pub const MAX_INDEX_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_SMOD_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ICON_BYTES: u64 = 512 * 1024;
pub const CATALOG_TTL_MS: u64 = 15 * 60 * 1000;
pub const MAX_ICON_CACHE_ENTRIES: usize = 64;
pub const MAX_ICON_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROJECT_ID_LEN: usize = 64;
const MAX_ICON_PATH_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogError {
    pub status: u16,
    pub message: String,
}

impl CatalogError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(413, message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(502, message)
    }
}

impl From<resourcepacks::ResourcepacksError> for CatalogError {
    fn from(value: resourcepacks::ResourcepacksError) -> Self {
        Self::new(
            value.status,
            value.message.replacen("resource pack", "catalog", 1),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogBuild {
    pub id: String,
    #[serde(default)]
    pub commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogCategory {
    pub id: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfficialRelease {
    pub version: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub sunrise: String,
    #[serde(default)]
    pub fits: Vec<String>,
    #[serde(default)]
    pub does_not_fit: Vec<String>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfficialProject {
    pub id: String,
    #[serde(default)]
    pub slug: String,
    #[serde(rename = "mod", default)]
    pub mod_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub downloads: u64,
    #[serde(default)]
    pub releases: Vec<OfficialRelease>,
}

impl OfficialProject {
    pub fn latest_release(&self) -> Option<&OfficialRelease> {
        self.releases.last()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Revocation {
    pub project: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfficialCatalog {
    pub schema: u8,
    pub serial: u64,
    pub generated: String,
    pub builds: Vec<CatalogBuild>,
    pub categories: Vec<CatalogCategory>,
    pub projects: Vec<OfficialProject>,
    pub revoked: Vec<Revocation>,
}

#[derive(Debug, Deserialize)]
struct RawIndex {
    #[serde(default)]
    schema: u8,
    #[serde(default)]
    serial: u64,
    #[serde(default)]
    generated: String,
    #[serde(default)]
    builds: Vec<CatalogBuild>,
    #[serde(default)]
    categories: Vec<CatalogCategory>,
    #[serde(default)]
    projects: Vec<RawProject>,
    #[serde(default)]
    revoked: Vec<Revocation>,
}

#[derive(Debug, Deserialize)]
struct RawProject {
    id: String,
    #[serde(default)]
    slug: String,
    #[serde(rename = "mod", default)]
    mod_id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    license: String,
    #[serde(default)]
    icon: String,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    downloads: u64,
    #[serde(default)]
    releases: Vec<RawRelease>,
}

#[derive(Debug, Deserialize)]
struct RawRelease {
    version: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    sunrise: String,
    #[serde(default)]
    fits: Vec<String>,
    #[serde(default)]
    does_not_fit: Vec<String>,
    file: RawFile,
}

#[derive(Debug, Deserialize)]
struct RawFile {
    #[serde(default)]
    url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    sha256: String,
}

impl OfficialCatalog {
    pub fn parse_str(raw: &str) -> Result<Self, CatalogError> {
        let parsed: RawIndex = serde_json::from_str(raw)
            .map_err(|e| CatalogError::invalid(format!("invalid official catalog JSON: {e}")))?;
        if parsed.schema != 2 {
            return Err(CatalogError::invalid(format!(
                "unsupported official catalog schema {} (expected 2)",
                parsed.schema
            )));
        }
        let mut project_revoked = HashSet::new();
        let mut release_revoked: HashMap<String, HashSet<String>> = HashMap::new();
        for rev in &parsed.revoked {
            let project = rev.project.trim();
            if project.is_empty() {
                continue;
            }
            match rev.sha256.as_deref().map(str::trim) {
                Some(sha) if !sha.is_empty() => {
                    release_revoked
                        .entry(project.to_string())
                        .or_default()
                        .insert(sha.to_ascii_lowercase());
                }
                _ => {
                    project_revoked.insert(project.to_string());
                }
            }
        }
        let mut seen_ids = HashSet::new();
        let mut projects = Vec::new();
        for raw_project in parsed.projects {
            let id = raw_project.id.trim().to_string();
            if id.is_empty() || !seen_ids.insert(id.clone()) {
                continue;
            }
            if project_revoked.contains(&id) {
                continue;
            }
            let revoked_hashes = release_revoked.get(&id);
            let releases: Vec<OfficialRelease> = raw_project
                .releases
                .into_iter()
                .filter(|r| {
                    let sha = r.file.sha256.as_str();
                    !revoked_hashes.is_some_and(|set| set.contains(&sha.to_ascii_lowercase()))
                })
                .map(|r| OfficialRelease {
                    version: r.version,
                    published: r.published,
                    sunrise: r.sunrise,
                    fits: r.fits,
                    does_not_fit: r.does_not_fit,
                    url: r.file.url,
                    size: r.file.size,
                    sha256: r.file.sha256.to_ascii_lowercase(),
                })
                .collect();
            if releases.is_empty() {
                continue;
            }
            projects.push(OfficialProject {
                id,
                slug: raw_project.slug,
                mod_id: raw_project.mod_id,
                kind: raw_project.kind,
                name: raw_project.name,
                summary: raw_project.summary,
                authors: raw_project.authors,
                license: raw_project.license,
                icon: raw_project.icon,
                categories: raw_project.categories,
                downloads: raw_project.downloads,
                releases,
            });
        }
        Ok(Self {
            schema: parsed.schema,
            serial: parsed.serial,
            generated: parsed.generated,
            builds: parsed.builds,
            categories: parsed.categories,
            projects,
            revoked: parsed.revoked,
        })
    }

    pub fn embedded() -> Self {
        let pinned = PinnedCatalog::builtin();
        let projects = pinned
            .plugins
            .into_iter()
            .map(|p| OfficialProject {
                id: p.id.clone(),
                slug: p.id.clone(),
                mod_id: p.id.clone(),
                kind: "native-mod".into(),
                name: p.name,
                summary: if p.summary.is_empty() {
                    "Embedded pinned starter plugin".into()
                } else {
                    p.summary
                },
                authors: Vec::new(),
                license: String::new(),
                icon: String::new(),
                categories: p.categories,
                downloads: 0,
                releases: vec![OfficialRelease {
                    version: p.version,
                    published: String::new(),
                    sunrise: String::new(),
                    fits: Vec::new(),
                    does_not_fit: Vec::new(),
                    url: String::new(),
                    size: 0,
                    sha256: p.sha256,
                }],
            })
            .collect();
        let categories = crate::plugin_catalog::categories()
            .into_iter()
            .map(|id| CatalogCategory {
                id: id.to_string(),
                icon: String::new(),
                kinds: vec!["native-mod".into()],
            })
            .collect();
        Self {
            schema: 2,
            serial: 0,
            generated: "embedded".into(),
            builds: Vec::new(),
            categories,
            projects,
            revoked: Vec::new(),
        }
    }

    pub fn filter_projects(
        &self,
        query: Option<&str>,
        category: Option<&str>,
        kind: Option<&str>,
        build: Option<&str>,
    ) -> Vec<&OfficialProject> {
        let needle = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| q.to_ascii_lowercase());
        let category = category.map(str::trim).filter(|c| !c.is_empty());
        let kind = kind.map(str::trim).filter(|k| !k.is_empty());
        let build = build.map(str::trim).filter(|b| !b.is_empty());
        self.projects
            .iter()
            .filter(|p| {
                if let Some(cat) = category
                    && !p.categories.iter().any(|c| c == cat)
                {
                    return false;
                }
                if let Some(k) = kind
                    && !p.kind.eq_ignore_ascii_case(k)
                {
                    return false;
                }
                if let Some(b) = build
                    && !p.releases.iter().any(|r| r.fits.iter().any(|f| f == b))
                {
                    return false;
                }
                if let Some(q) = &needle {
                    let haystack = format!(
                        "{} {} {} {} {} {}",
                        p.name,
                        p.slug,
                        p.mod_id,
                        p.id,
                        p.summary,
                        p.categories.join(" ")
                    )
                    .to_ascii_lowercase();
                    if !haystack.contains(q) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogModView {
    pub id: String,
    pub slug: String,
    #[serde(rename = "mod")]
    pub mod_id: String,
    pub kind: String,
    pub name: String,
    pub summary: String,
    pub authors: Vec<String>,
    pub license: String,
    pub icon_url: String,
    pub has_icon: bool,
    pub categories: Vec<String>,
    pub downloads: u64,
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub fits: Vec<String>,
    pub does_not_fit: Vec<String>,
    pub published: String,
    pub sunrise: String,
}

impl CatalogModView {
    pub fn from_project(project: &OfficialProject) -> Option<Self> {
        let release = project.latest_release()?;
        Some(Self {
            id: project.id.clone(),
            slug: project.slug.clone(),
            mod_id: project.mod_id.clone(),
            kind: project.kind.clone(),
            name: project.name.clone(),
            summary: project.summary.clone(),
            authors: project.authors.clone(),
            license: project.license.clone(),
            icon_url: format!("/api/v1/catalog/icon/{}", project.id),
            has_icon: !project.icon.is_empty() && validate_icon_rel_path(&project.icon).is_ok(),
            categories: project.categories.clone(),
            downloads: project.downloads,
            version: release.version.clone(),
            size: release.size,
            sha256: release.sha256.clone(),
            fits: release.fits.clone(),
            does_not_fit: release.does_not_fit.clone(),
            published: release.published.clone(),
            sunrise: release.sunrise.clone(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogSource {
    Live,
    Embedded,
}

struct CatalogCache {
    expires_at_ms: u64,
    catalog: OfficialCatalog,
    source: CatalogSource,
}

#[derive(Clone)]
struct CachedIcon {
    content_type: &'static str,
    bytes: Vec<u8>,
}

impl CachedIcon {
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

#[derive(Default)]
struct IconCache {
    entries: HashMap<String, CachedIcon>,
    order: VecDeque<String>,
    total_bytes: usize,
}

impl IconCache {
    fn get(&mut self, key: &str) -> Option<CachedIcon> {
        let value = self.entries.get(key)?.clone();
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.to_string());
        Some(value)
    }

    fn insert(&mut self, key: String, icon: CachedIcon) {
        if let Some(old) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(icon.len());
        self.entries.insert(key.clone(), icon);
        self.order.push_back(key);
        while self.entries.len() > MAX_ICON_CACHE_ENTRIES
            || (self.total_bytes > MAX_ICON_CACHE_BYTES && self.entries.len() > 1)
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            }
        }
    }
}

struct CatalogInner {
    cache: Mutex<Option<CatalogCache>>,
    icons: Mutex<IconCache>,
    offline: bool,
}

#[derive(Clone)]
pub struct CatalogClient {
    inner: Arc<CatalogInner>,
}

impl std::fmt::Debug for CatalogClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogClient")
            .field("offline", &self.inner.offline)
            .finish()
    }
}

impl Default for CatalogClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CatalogClient {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(CatalogInner {
                cache: Mutex::new(None),
                icons: Mutex::new(IconCache::default()),
                offline: false,
            }),
        }
    }

    pub fn offline() -> Self {
        Self {
            inner: Arc::new(CatalogInner {
                cache: Mutex::new(None),
                icons: Mutex::new(IconCache::default()),
                offline: true,
            }),
        }
    }

    pub fn is_offline(&self) -> bool {
        self.inner.offline
    }

    pub fn seed_fixture(&self, raw: &str) -> Result<OfficialCatalog, CatalogError> {
        let catalog = OfficialCatalog::parse_str(raw)?;
        let cache = CatalogCache {
            expires_at_ms: now_ms().saturating_add(CATALOG_TTL_MS),
            catalog: catalog.clone(),
            source: CatalogSource::Live,
        };
        *self.inner.cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(cache);
        Ok(catalog)
    }

    fn cached_fresh(&self, now: u64) -> Option<(OfficialCatalog, CatalogSource)> {
        let guard = self.inner.cache.lock().unwrap_or_else(|p| p.into_inner());
        let cache = guard.as_ref()?;
        if now < cache.expires_at_ms {
            Some((cache.catalog.clone(), cache.source))
        } else {
            None
        }
    }

    fn store_cache(&self, catalog: OfficialCatalog, source: CatalogSource, now: u64) {
        let cache = CatalogCache {
            expires_at_ms: now.saturating_add(CATALOG_TTL_MS),
            catalog,
            source,
        };
        *self.inner.cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(cache);
    }

    pub fn snapshot_with_source(&self) -> (OfficialCatalog, CatalogSource) {
        let now = now_ms();
        if let Some(hit) = self.cached_fresh(now) {
            return hit;
        }
        if !self.inner.offline
            && let Ok(catalog) = Self::fetch_index()
        {
            self.store_cache(catalog.clone(), CatalogSource::Live, now);
            return (catalog, CatalogSource::Live);
        }
        let embedded = OfficialCatalog::embedded();
        self.store_cache(embedded.clone(), CatalogSource::Embedded, now);
        (embedded, CatalogSource::Embedded)
    }

    pub fn snapshot(&self) -> OfficialCatalog {
        self.snapshot_with_source().0
    }

    pub fn fetch_live_strict(&self) -> Result<OfficialCatalog, CatalogError> {
        if self.inner.offline {
            return Err(CatalogError::bad_gateway(
                "catalog client is offline; live catalog unavailable",
            ));
        }
        let now = now_ms();
        let catalog = Self::fetch_index()?;
        self.store_cache(catalog.clone(), CatalogSource::Live, now);
        Ok(catalog)
    }

    fn fetch_index() -> Result<OfficialCatalog, CatalogError> {
        let allowlist = vec![CATALOG_HOST.to_string()];
        let (bytes, _) =
            resourcepacks::fetch_external_archive(CATALOG_INDEX_URL, &allowlist, MAX_INDEX_BYTES)?;
        let raw = std::str::from_utf8(&bytes)
            .map_err(|_| CatalogError::bad_gateway("official catalog index is not UTF-8"))?;
        OfficialCatalog::parse_str(raw).map_err(|e| CatalogError::bad_gateway(e.message))
    }

    pub fn find_release(
        &self,
        mod_id: &str,
        sha256: &str,
    ) -> Result<(OfficialProject, OfficialRelease), CatalogError> {
        let sha = sha256.trim().to_ascii_lowercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CatalogError::invalid(
                "sha256 must be an exact 64-hex digest",
            ));
        }
        let wanted = mods::canonical_mod_id(mod_id);
        let catalog = self.snapshot();
        for project in &catalog.projects {
            let matches = mods::canonical_mod_id(&project.mod_id) == wanted
                || mods::canonical_mod_id(&project.slug) == wanted
                || mods::canonical_mod_id(&project.id) == wanted;
            if !matches {
                continue;
            }
            if let Some(release) = project
                .releases
                .iter()
                .find(|r| r.sha256.eq_ignore_ascii_case(&sha))
            {
                return Ok((project.clone(), release.clone()));
            }
        }
        Err(CatalogError::invalid(
            "release is not in the official catalog or has been revoked",
        ))
    }

    pub fn fetch_release_artifact(
        &self,
        release: &OfficialRelease,
        provided: Option<&[u8]>,
    ) -> Result<Vec<u8>, CatalogError> {
        let expected = release.sha256.trim().to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CatalogError::invalid(
                "official catalog release has an invalid sha256",
            ));
        }
        let bytes = if let Some(bytes) = provided {
            if bytes.len() as u64 > MAX_SMOD_BYTES {
                return Err(CatalogError::too_large(
                    "catalog artifact exceeds the 64 MiB cap",
                ));
            }
            bytes.to_vec()
        } else {
            if release.url.trim().is_empty() {
                return Err(CatalogError::invalid(
                    "official catalog release has no download URL",
                ));
            }
            let allowlist: Vec<String> = CATALOG_DOWNLOAD_HOSTS
                .iter()
                .map(|h| (*h).to_string())
                .collect();
            let (bytes, _) =
                resourcepacks::fetch_external_archive(&release.url, &allowlist, MAX_SMOD_BYTES)?;
            bytes
        };
        if sha256_hex(&bytes) != expected {
            return Err(CatalogError::invalid(
                "catalog artifact sha256 does not match official catalog digest",
            ));
        }
        Ok(bytes)
    }

    pub fn preload_icon(&self, project_id: &str, bytes: &[u8]) -> Result<(), CatalogError> {
        validate_project_id(project_id)?;
        let content_type = validate_icon_bytes(bytes)?;
        let icon = CachedIcon {
            content_type,
            bytes: bytes.to_vec(),
        };
        self.inner
            .icons
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(project_id.to_string(), icon);
        Ok(())
    }

    pub fn resolve_icon(&self, project_id: &str) -> Result<CatalogIcon, CatalogError> {
        validate_project_id(project_id)?;
        let catalog = self.snapshot();
        let project = catalog
            .projects
            .iter()
            .find(|p| p.id == project_id)
            .ok_or_else(|| CatalogError::not_found("unknown catalog project"))?;
        if project.icon.is_empty() {
            return Err(CatalogError::not_found("catalog project has no icon"));
        }
        self.resolve_icon_path(project_id, &project.icon)
    }

    pub fn resolve_icon_path(
        &self,
        cache_key: &str,
        rel_path: &str,
    ) -> Result<CatalogIcon, CatalogError> {
        validate_project_id(cache_key)?;
        if let Some(icon) = self.icon_from_cache(cache_key) {
            return Ok(icon);
        }
        let rel = validate_icon_rel_path(rel_path)?;
        if self.inner.offline {
            return Err(CatalogError::new(
                503,
                "catalog is offline; icon is not cached",
            ));
        }
        let url = format!("{CATALOG_BASE_URL}{rel}");
        let allowlist = vec![CATALOG_HOST.to_string()];
        let (bytes, _) = resourcepacks::fetch_external_archive(&url, &allowlist, MAX_ICON_BYTES)?;
        let content_type = validate_icon_bytes(&bytes)?;
        let icon = CachedIcon {
            content_type,
            bytes: bytes.clone(),
        };
        self.inner
            .icons
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(cache_key.to_string(), icon);
        Ok(CatalogIcon {
            content_type,
            bytes,
        })
    }

    fn icon_from_cache(&self, key: &str) -> Option<CatalogIcon> {
        let cached = self
            .inner
            .icons
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(key)?;
        Some(CatalogIcon {
            content_type: cached.content_type,
            bytes: cached.bytes,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CatalogIcon {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

pub fn validate_project_id(project_id: &str) -> Result<(), CatalogError> {
    let id = project_id;
    if id.is_empty()
        || id.len() > MAX_PROJECT_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CatalogError::invalid("invalid catalog project id"));
    }
    Ok(())
}

pub fn validate_icon_rel_path(raw: &str) -> Result<String, CatalogError> {
    let path = raw.trim();
    if path.is_empty() || path.len() > MAX_ICON_PATH_LEN {
        return Err(CatalogError::invalid("invalid catalog icon path"));
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('%')
        || path.contains('?')
        || path.contains('#')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CatalogError::invalid("invalid catalog icon path"));
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 2 || segments[0] != "pages" {
        return Err(CatalogError::invalid(
            "catalog icon path must be under pages/",
        ));
    }
    for segment in &segments {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(CatalogError::invalid("invalid catalog icon path segment"));
        }
    }
    Ok(path.to_string())
}

pub fn icon_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub fn validate_icon_bytes(bytes: &[u8]) -> Result<&'static str, CatalogError> {
    if bytes.is_empty() {
        return Err(CatalogError::invalid("catalog icon is empty"));
    }
    if bytes.len() as u64 > MAX_ICON_BYTES {
        return Err(CatalogError::too_large(
            "catalog icon exceeds the 512 KiB cap",
        ));
    }
    icon_content_type(bytes)
        .ok_or_else(|| CatalogError::invalid("catalog icon is not PNG, JPEG or WebP"))
}
