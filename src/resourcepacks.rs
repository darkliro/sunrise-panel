//! Resource Packs Manager and lossless `server.properties` editor with SSRF defense.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::archive::{self, ArchiveError, ArchiveLimits};
use crate::datapacks;
use crate::store::{make_uuidv7, now_ms, sha256_hex};
use crate::wire::ErrorCode;

pub const MAX_COMPRESSED_BYTES: u64 = archive::MAX_COMPRESSED_BYTES;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_ENTRY_BYTES: u64 = archive::MAX_ENTRY_BYTES;
pub const MAX_EXPANDED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_RATIO: u64 = 100;
pub const MAX_PATH_BYTES: usize = archive::MAX_PATH_BYTES;
pub const MAX_MCMETA_BYTES: u64 = datapacks::MAX_MCMETA_BYTES;
pub const MAX_URL_LEN: usize = 2048;
pub const MAX_PROMPT_LEN: usize = 512;
pub const MAX_REDIRECTS: usize = 4;
pub const MAX_FETCH_BYTES: u64 = MAX_COMPRESSED_BYTES;
pub const FETCH_TIMEOUT_SECS: u64 = 10;

pub fn resourcepack_limits() -> ArchiveLimits {
    ArchiveLimits {
        max_compressed_bytes: MAX_COMPRESSED_BYTES,
        max_expanded_bytes: MAX_EXPANDED_BYTES,
        max_entries: MAX_ENTRIES,
        max_entry_bytes: MAX_ENTRY_BYTES,
        max_ratio: MAX_RATIO,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcepacksError {
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
}

impl ResourcepacksError {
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

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(413, ErrorCode::PayloadTooLarge, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, ErrorCode::Internal, message)
    }
}

impl From<ArchiveError> for ResourcepacksError {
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

// ─── SHA-1 (Minecraft resource-pack-sha1) ───────────────────────────────────

pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = String::with_capacity(40);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn is_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_server_id(server_id: &str) -> Result<String, ResourcepacksError> {
    if server_id.is_empty()
        || server_id.len() > 64
        || !server_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ResourcepacksError::invalid("invalid server_id"));
    }
    Ok(server_id.to_string())
}

pub fn validate_version_id(version_id: &str) -> Result<(), ResourcepacksError> {
    if version_id.is_empty()
        || version_id.len() > 80
        || version_id.starts_with('.')
        || version_id.contains("..")
        || !version_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ResourcepacksError::invalid(
            "invalid resource pack version_id",
        ));
    }
    Ok(())
}

pub fn validate_snapshot_id(snapshot_id: &str) -> Result<(), ResourcepacksError> {
    if snapshot_id.is_empty()
        || snapshot_id.len() > 128
        || snapshot_id.starts_with('.')
        || snapshot_id.contains("..")
        || !snapshot_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ResourcepacksError::invalid("invalid snapshot_id"));
    }
    Ok(())
}

pub fn validate_upload_filename(filename: &str) -> Result<String, ResourcepacksError> {
    let trimmed = filename.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return Err(ResourcepacksError::invalid(
            "invalid resource pack filename",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(ResourcepacksError::invalid(
            "resource pack filename contains forbidden characters",
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(ResourcepacksError::invalid(
            "resource pack filename contains traversal",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.ends_with(".zip") {
        return Err(ResourcepacksError::invalid(
            "resource pack filename must end with .zip",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn decode_upload_b64(input: &str) -> Result<Vec<u8>, ResourcepacksError> {
    if input.len() as u64 > MAX_COMPRESSED_BYTES / 3 * 4 + 16 {
        return Err(ResourcepacksError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    let bytes = crate::mods::decode_base64(input).map_err(|e| ResourcepacksError {
        status: e.status,
        code: e.code,
        message: e.message,
    })?;
    if bytes.len() as u64 > MAX_COMPRESSED_BYTES {
        return Err(ResourcepacksError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct ValidatedResourcePack {
    pub filename: String,
    pub pack_format: i64,
    pub description: String,
    pub sha1: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub entry_count: usize,
}

pub fn validate_resource_pack_archive(
    filename: &str,
    bytes: &[u8],
) -> Result<ValidatedResourcePack, ResourcepacksError> {
    if bytes.len() as u64 > MAX_COMPRESSED_BYTES {
        return Err(ResourcepacksError::too_large(
            "resource pack exceeds the 64 MiB compressed cap",
        ));
    }
    let filename = validate_upload_filename(filename)?;
    let limits = resourcepack_limits();
    let report = archive::validate_zip_with_limits(bytes, &limits)?;
    let meta_raw =
        archive::read_zip_entry_with_limits(bytes, "pack.mcmeta", MAX_MCMETA_BYTES, &limits)?;
    let meta = datapacks::parse_pack_mcmeta(&meta_raw).map_err(|e| ResourcepacksError {
        status: e.status,
        code: e.code,
        message: e.message,
    })?;
    Ok(ValidatedResourcePack {
        filename,
        pack_format: meta.pack_format,
        description: meta.description,
        sha1: sha1_hex(bytes),
        sha256: sha256_hex(bytes),
        size_bytes: bytes.len() as u64,
        entry_count: report.entries.len(),
    })
}

// ─── Download header sanitization ───────────────────────────────────────────

pub fn sanitize_ascii_filename(filename: &str) -> String {
    let mut out = String::new();
    for ch in filename.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.len() > 120 {
        out.truncate(120);
    }
    if out.is_empty() {
        out.push_str("resource-pack");
    }
    if !out.to_ascii_lowercase().ends_with(".zip") {
        out.push_str(".zip");
    }
    out
}

pub fn rfc5987_encode(filename: &str) -> String {
    let mut out = String::new();
    for b in filename.as_bytes() {
        let is_attr = b.is_ascii_alphanumeric()
            || matches!(
                *b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if is_attr {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn content_disposition(filename: &str) -> String {
    let ascii = sanitize_ascii_filename(filename);
    let encoded = rfc5987_encode(filename);
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

// ─── URL / SSRF defense ─────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 127)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 {
        return true;
    }
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if seg[0] == 0x2002 {
        return true;
    }
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return true;
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return true;
    }
    if (seg[0] & 0xe000) == 0x2000 && seg[0] != 0x2001 && seg[0] != 0x2002 {
        // global unicast 2000::/3 (excluding blocked special ranges above)
        return false;
    }
    // reject other unspecified/reserved space; allow known global unicast 2000::/3 and 2600:: etc
    let global = (seg[0] & 0xe000) == 0x2000 || (seg[0] & 0xfe00) == 0x2400 || seg[0] == 0x2a00;
    !global
}

fn parse_legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::new();
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let (radix, digits) = if let Some(rest) = part.strip_prefix("0x") {
            (16, rest)
        } else if part.len() > 1 && part.starts_with('0') {
            (8, &part[1..])
        } else {
            (10, *part)
        };
        if digits.is_empty() {
            return None;
        }
        let v = u32::from_str_radix(digits, radix).ok()?;
        vals.push(v);
    }
    let last = vals.pop()?;
    let n = parts.len();
    if vals.len() > 3 {
        return None;
    }
    let mut full: u64 = 0;
    for v in &vals {
        if *v > 0xff {
            return None;
        }
        full = (full << 8) | *v as u64;
    }
    let max_last: u64 = (1u64 << (8 * (5 - n))) - 1;
    if (last as u64) > max_last {
        return None;
    }
    full = (full << (8 * (5 - n))) | last as u64;
    Some(Ipv4Addr::from((full & 0xffff_ffff) as u32))
}

fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") || !host.contains('.') {
        return false;
    }
    if host
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

pub fn parse_https_url(
    raw: &str,
    allowlist: &[String],
) -> Result<ValidatedUrl, ResourcepacksError> {
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err(ResourcepacksError::invalid(
            "resource pack URL is empty or too long",
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\0')
    {
        return Err(ResourcepacksError::invalid(
            "resource pack URL contains control characters",
        ));
    }
    if raw.contains('#') {
        return Err(ResourcepacksError::invalid(
            "resource pack URL fragments are not allowed",
        ));
    }
    if raw.contains('\\') {
        return Err(ResourcepacksError::invalid(
            "resource pack URL contains a backslash",
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%0d") || lower.contains("%0a") || lower.contains("%00") {
        return Err(ResourcepacksError::invalid(
            "resource pack URL contains encoded control bytes",
        ));
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
        .ok_or_else(|| ResourcepacksError::invalid("resource pack URL must use https://"))?;
    if rest.is_empty() {
        return Err(ResourcepacksError::invalid("resource pack URL has no host"));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(ResourcepacksError::invalid(
            "resource pack URL must not contain userinfo",
        ));
    }
    let (host_raw, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(ResourcepacksError::invalid(
                "resource pack URL has malformed IPv6 host",
            ));
        };
        let host = &authority[1..end];
        let tail = &authority[end + 1..];
        let port = if tail.is_empty() {
            443u16
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(ResourcepacksError::invalid(
                "resource pack URL has malformed IPv6 authority",
            ));
        };
        (host.to_string(), port)
    } else {
        if authority.matches(':').count() > 1 {
            return Err(ResourcepacksError::invalid(
                "resource pack URL has malformed host",
            ));
        }
        if let Some((h, p)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(ResourcepacksError::invalid("resource pack URL has no host"));
            }
            (h.to_string(), parse_port(p)?)
        } else {
            (authority.to_string(), 443u16)
        }
    };
    if host_raw.contains('%') {
        return Err(ResourcepacksError::invalid(
            "resource pack URL zone IDs are not allowed",
        ));
    }
    let host = host_raw.to_ascii_lowercase();
    let is_bracket_v6 = authority.starts_with('[');
    if is_bracket_v6 {
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| ResourcepacksError::invalid("resource pack URL has invalid IPv6 host"))?;
        if is_blocked_ip(IpAddr::V6(ip)) {
            return Err(ResourcepacksError::invalid(
                "resource pack URL host is a non-global-unicast IP address",
            ));
        }
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if is_blocked_ip(IpAddr::V4(ip)) {
            return Err(ResourcepacksError::invalid(
                "resource pack URL host is a non-global-unicast IP address",
            ));
        }
    } else if let Some(legacy) = parse_legacy_ipv4(&host) {
        if is_blocked_ip(IpAddr::V4(legacy)) {
            return Err(ResourcepacksError::invalid(
                "resource pack URL host is a non-global-unicast IP address",
            ));
        }
    } else if host.contains(':') {
        return Err(ResourcepacksError::invalid(
            "resource pack URL has malformed IPv6 host",
        ));
    } else if !valid_hostname(&host) {
        return Err(ResourcepacksError::invalid(
            "resource pack URL host is invalid",
        ));
    }
    let allowed = allowlist.iter().any(|h| {
        let h = h.trim().to_ascii_lowercase();
        !h.is_empty() && h == host
    });
    if !allowed {
        return Err(ResourcepacksError::invalid(format!(
            "resource pack URL host is not allowlisted: {host}"
        )));
    }
    let path_and_query = if authority_end < rest.len() {
        rest[authority_end..].to_string()
    } else {
        "/".to_string()
    };
    let path_only = path_and_query.split('?').next().unwrap_or("");
    if path_only.split('/').any(|seg| seg == ".." || seg == ".")
        || path_only.to_ascii_lowercase().contains("%2e")
    {
        return Err(ResourcepacksError::invalid(
            "resource pack URL path contains dot traversal",
        ));
    }
    let port_part = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    let normalized = format!(
        "https://{}{}{}",
        host_display(&host, is_bracket_v6),
        port_part,
        path_and_query
    );
    Ok(ValidatedUrl {
        url: normalized,
        host,
        port,
        path_and_query,
    })
}

fn host_display(host: &str, bracket_v6: bool) -> String {
    if bracket_v6 {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn parse_port(p: &str) -> Result<u16, ResourcepacksError> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ResourcepacksError::invalid(
            "resource pack URL port is invalid",
        ));
    }
    let port: u16 = p
        .parse()
        .map_err(|_| ResourcepacksError::invalid("resource pack URL port is invalid"))?;
    if port == 0 {
        return Err(ResourcepacksError::invalid(
            "resource pack URL port is invalid",
        ));
    }
    Ok(port)
}

pub fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, ResourcepacksError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ResourcepacksError::invalid(format!("DNS resolution failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ResourcepacksError::invalid(
            "DNS resolution returned no addresses",
        ));
    }
    for addr in &addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(ResourcepacksError::invalid(
                "resource pack host resolves to a non-global-unicast IP address",
            ));
        }
    }
    Ok(addrs)
}

pub fn resolve_redirect_url(
    base: &ValidatedUrl,
    location: &str,
    allowlist: &[String],
) -> Result<ValidatedUrl, ResourcepacksError> {
    let loc = location.trim();
    if loc.is_empty() || loc.len() > MAX_URL_LEN {
        return Err(ResourcepacksError::invalid("redirect location is invalid"));
    }
    if loc
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(ResourcepacksError::invalid(
            "redirect location contains forbidden characters",
        ));
    }
    if loc.contains('#') {
        return Err(ResourcepacksError::invalid(
            "redirect location fragments are not allowed",
        ));
    }
    let candidate = if loc.starts_with("https://") || loc.starts_with("HTTPS://") {
        loc.to_string()
    } else if loc.starts_with("http://") || loc.starts_with("HTTP://") {
        return Err(ResourcepacksError::invalid("redirect must remain https"));
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        let origin = format!(
            "https://{}{}",
            if base.host.contains(':') {
                format!("[{}]", base.host)
            } else {
                base.host.clone()
            },
            if base.port == 443 {
                String::new()
            } else {
                format!(":{}", base.port)
            }
        );
        if loc.starts_with('/') {
            format!("{origin}{loc}")
        } else {
            let dir = match base.path_and_query.rfind('/') {
                Some(idx) => &base.path_and_query[..=idx],
                None => "/",
            };
            format!("{origin}{dir}{loc}")
        }
    };
    parse_https_url(&candidate, allowlist)
}

pub fn fetch_external_archive(
    raw_url: &str,
    allowlist: &[String],
    max_bytes: u64,
) -> Result<(Vec<u8>, ValidatedUrl), ResourcepacksError> {
    let mut current = parse_https_url(raw_url, allowlist)?;
    let max_bytes = max_bytes.min(MAX_FETCH_BYTES);
    for hop in 0..=MAX_REDIRECTS {
        let host = current.host.clone();
        let port = current.port;
        let resolver = move |netloc: &str| -> std::io::Result<Vec<SocketAddr>> {
            let host = netloc
                .strip_prefix('[')
                .and_then(|s| s.split(']').next())
                .unwrap_or_else(|| netloc.rsplit_once(':').map(|(h, _)| h).unwrap_or(netloc));
            let port = netloc
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(port);
            resolve_public_addrs(host, port)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.message))
        };
        let timeout = Duration::from_secs(FETCH_TIMEOUT_SECS);
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .timeout(timeout)
            .resolver(resolver)
            .build();
        let response = match agent.get(&current.url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, _)) => {
                return Err(ResourcepacksError::invalid(format!(
                    "external fetch failed for host {host}"
                )));
            }
            Err(_) => {
                return Err(ResourcepacksError::invalid(format!(
                    "external fetch failed for host {host}"
                )));
            }
        };
        let status = response.status();
        if (300..400).contains(&status) {
            if hop == MAX_REDIRECTS {
                return Err(ResourcepacksError::invalid("too many redirects"));
            }
            let Some(location) = response.header("location") else {
                return Err(ResourcepacksError::invalid(
                    "redirect without Location header",
                ));
            };
            let next = resolve_redirect_url(&current, location, allowlist)?;
            let _ = resolve_public_addrs(&next.host, next.port)?;
            current = next;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(ResourcepacksError::invalid(format!(
                "external fetch returned HTTP {status}"
            )));
        }
        if let Some(len) = response
            .header("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            && len > max_bytes
        {
            return Err(ResourcepacksError::too_large(
                "external resource pack exceeds the 64 MiB cap",
            ));
        }
        let mut reader = response.into_reader().take(max_bytes + 1);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|e| ResourcepacksError::invalid(format!("external fetch read failed: {e}")))?;
        if bytes.len() as u64 > max_bytes {
            return Err(ResourcepacksError::too_large(
                "external resource pack exceeds the 64 MiB cap",
            ));
        }
        return Ok((bytes, current));
    }
    Err(ResourcepacksError::invalid("too many redirects"))
}

// ─── Lossless server.properties parser/editor ───────────────────────────────

pub const ALLOWED_PROPERTY_KEYS: [&str; 4] = [
    "resource-pack",
    "resource-pack-sha1",
    "resource-pack-prompt",
    "require-resource-pack",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyLine {
    pub raw: String,
    pub eol: String,
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertiesDoc {
    pub lines: Vec<PropertyLine>,
    pub dominant_eol: String,
}

fn parse_key_value(raw: &str) -> Option<(String, String, usize)> {
    let trimmed_start = raw.trim_start();
    if trimmed_start.is_empty() || trimmed_start.starts_with('#') || trimmed_start.starts_with('!')
    {
        return None;
    }
    let start = raw.len() - trimmed_start.len();
    let bytes = raw.as_bytes();
    let mut key_end = start;
    let mut escaped = false;
    while key_end < bytes.len() {
        let b = bytes[key_end];
        if escaped {
            escaped = false;
            key_end += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            key_end += 1;
            continue;
        }
        if b == b'=' || b == b':' || b == b' ' || b == b'\t' || b == b'\x0c' {
            break;
        }
        key_end += 1;
    }
    if key_end == start {
        return None;
    }
    let key = raw[start..key_end].to_string();
    let mut sep_end = key_end;
    while sep_end < bytes.len() && matches!(bytes[sep_end], b' ' | b'\t' | b'\x0c') {
        sep_end += 1;
    }
    if sep_end < bytes.len() && (bytes[sep_end] == b'=' || bytes[sep_end] == b':') {
        sep_end += 1;
        while sep_end < bytes.len() && matches!(bytes[sep_end], b' ' | b'\t' | b'\x0c') {
            sep_end += 1;
        }
    }
    let value = raw[sep_end..].trim_end().to_string();
    Some((key, value, sep_end))
}

impl PropertiesDoc {
    pub fn parse(text: &str) -> Self {
        let mut lines = Vec::new();
        let bytes = text.as_bytes();
        let mut i = 0usize;
        let mut dominant_eol: Option<String> = None;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let (content_end, eol) = if i < bytes.len() && bytes[i] == b'\n' {
                if i > start && bytes[i - 1] == b'\r' {
                    (i - 1, "\r\n".to_string())
                } else {
                    (i, "\n".to_string())
                }
            } else {
                (i, String::new())
            };
            let raw = text[start..content_end].to_string();
            if dominant_eol.is_none() && !eol.is_empty() {
                dominant_eol = Some(eol.clone());
            }
            let key = parse_key_value(&raw).map(|(k, _, _)| k);
            lines.push(PropertyLine { raw, eol, key });
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
        }
        if text.is_empty() {
            dominant_eol = None;
        }
        Self {
            lines,
            dominant_eol: dominant_eol.unwrap_or_else(|| "\n".to_string()),
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        let mut found = None;
        for line in &self.lines {
            if let Some((k, value, _)) = parse_key_value(&line.raw)
                && k == key
            {
                found = Some(value);
            }
        }
        found
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(&line.raw);
            out.push_str(&line.eol);
        }
        out
    }

    pub fn redacted_text(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            let rendered = if let Some((key, _, sep_end)) = parse_key_value(&line.raw)
                && is_secret_key(&key)
            {
                format!("{}[REDACTED]", &line.raw[..sep_end])
            } else {
                line.raw.clone()
            };
            out.push_str(&rendered);
            out.push_str(&line.eol);
        }
        out
    }

    pub fn apply_changes(&self, changes: &BTreeMap<String, Option<String>>) -> Self {
        let eol = self.dominant_eol.clone();
        let mut lines: Vec<PropertyLine> = Vec::with_capacity(self.lines.len() + changes.len());
        let mut seen: Vec<String> = Vec::new();
        for line in &self.lines {
            let parsed = parse_key_value(&line.raw);
            if let Some((key, _, sep_end)) = parsed
                && let Some(update) = changes.get(&key)
            {
                seen.push(key);
                if let Some(value) = update {
                    let new_raw = format!("{}{}", &line.raw[..sep_end], value);
                    lines.push(PropertyLine {
                        raw: new_raw,
                        eol: line.eol.clone(),
                        key: Some(line.key.clone().unwrap_or_default()),
                    });
                }
                continue;
            }
            lines.push(line.clone());
        }
        for (key, update) in changes {
            if seen.iter().any(|s| s == key) {
                continue;
            }
            if let Some(value) = update {
                if let Some(last) = lines.last_mut()
                    && last.eol.is_empty()
                {
                    last.eol = eol.clone();
                }
                lines.push(PropertyLine {
                    raw: format!("{key}={value}"),
                    eol: eol.clone(),
                    key: Some(key.clone()),
                });
            }
        }
        Self {
            lines,
            dominant_eol: eol,
        }
    }
}

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "rcon.password"
        || lower.contains("password")
        || lower.ends_with(".secret")
        || lower.ends_with(".token")
}

pub fn validate_property_key(key: &str) -> Result<String, ResourcepacksError> {
    let key = key.trim();
    if key.is_empty()
        || key.len() > 128
        || key
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '=' || c == ':' || c == '#')
    {
        return Err(ResourcepacksError::invalid("invalid server.properties key"));
    }
    Ok(key.to_string())
}

pub fn validate_property_value(key: &str, value: &str) -> Result<String, ResourcepacksError> {
    if value.len() > MAX_URL_LEN {
        return Err(ResourcepacksError::invalid(format!(
            "property {key} exceeds the length cap"
        )));
    }
    if value
        .chars()
        .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
    {
        return Err(ResourcepacksError::invalid(format!(
            "property {key} contains CR/LF/NUL or control characters"
        )));
    }
    let lower = value.to_ascii_lowercase();
    if lower.contains("\\u000a") || lower.contains("\\u000d") || lower.contains("\\u0000") {
        return Err(ResourcepacksError::invalid(format!(
            "property {key} contains a unicode newline/NUL escape injection"
        )));
    }
    match key {
        "resource-pack-sha1" => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            if !is_sha1_hex(trimmed) {
                return Err(ResourcepacksError::invalid(
                    "resource-pack-sha1 must be a 40-hex SHA-1 digest",
                ));
            }
            Ok(trimmed.to_ascii_lowercase())
        }
        "require-resource-pack" => {
            let trimmed = value.trim().to_ascii_lowercase();
            if trimmed != "true" && trimmed != "false" {
                return Err(ResourcepacksError::invalid(
                    "require-resource-pack must be true or false",
                ));
            }
            Ok(trimmed)
        }
        "resource-pack-prompt" => {
            if value.chars().count() > MAX_PROMPT_LEN {
                return Err(ResourcepacksError::invalid(
                    "resource-pack-prompt exceeds the 512 char cap",
                ));
            }
            Ok(value.to_string())
        }
        _ => Ok(value.to_string()),
    }
}

// ─── Persistent state ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePackVersion {
    pub version_id: String,
    pub filename: String,
    pub sha1: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub pack_format: i64,
    pub description: String,
    pub entry_count: usize,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPackConfig {
    pub url: String,
    pub sha1: Option<String>,
    pub prompt: Option<String>,
    pub require_resource_pack: Option<bool>,
    pub verified: bool,
    #[serde(default)]
    pub pack_format: Option<i64>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcepacksState {
    #[serde(default)]
    pub server_id: String,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default)]
    pub versions: BTreeMap<String, ResourcePackVersion>,
    #[serde(default)]
    pub external: Option<ExternalPackConfig>,
    #[serde(default)]
    pub active_version_id: Option<String>,
}

fn default_revision() -> u64 {
    1
}

impl Default for ResourcepacksState {
    fn default() -> Self {
        Self {
            server_id: String::new(),
            revision: 1,
            versions: BTreeMap::new(),
            external: None,
            active_version_id: None,
        }
    }
}

impl ResourcepacksState {
    pub fn state_sha256(&self) -> String {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePackVersionView {
    pub version_id: String,
    pub filename: String,
    pub sha1: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub pack_format: i64,
    pub description: String,
    pub entry_count: usize,
    pub created_at_ms: u64,
    pub active: bool,
    pub download_path: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePackSnapshotSummary {
    pub snapshot_id: String,
    pub server_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub properties_sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcepacksView {
    pub server_id: String,
    pub revision: u64,
    pub state_sha256: String,
    pub properties_path: String,
    pub properties_exists: bool,
    pub properties_sha256: String,
    pub properties_redacted: String,
    pub active_version_id: Option<String>,
    pub external: Option<ExternalPackConfig>,
    pub require_resource_pack: bool,
    pub resource_pack: Option<String>,
    pub resource_pack_sha1: Option<String>,
    pub resource_pack_prompt: Option<String>,
    pub external_fetch_enabled: bool,
    pub external_host_allowlist: Vec<String>,
    pub versions: Vec<ResourcePackVersionView>,
    pub snapshots: Vec<ResourcePackSnapshotSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropertiesChange {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropertiesPreview {
    pub server_id: String,
    pub base_sha256: String,
    pub new_sha256: String,
    pub valid: bool,
    pub changes: Vec<PropertiesChange>,
    pub diff_before: String,
    pub diff_after: String,
    pub diff: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServerPropertiesPatch {
    #[serde(default)]
    pub resource_pack: Option<String>,
    #[serde(default)]
    pub resource_pack_sha1: Option<String>,
    #[serde(default)]
    pub resource_pack_prompt: Option<String>,
    #[serde(default)]
    pub require_resource_pack: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropertySnapshotRecord {
    pub snapshot_id: String,
    pub server_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub properties_sha256: String,
    pub size_bytes: u64,
    pub mode: u32,
}

#[derive(Debug, Clone)]
pub struct PropertiesFile {
    pub path: PathBuf,
    pub exists: bool,
    pub raw: Vec<u8>,
    pub sha256: String,
    pub mode: u32,
    pub doc: PropertiesDoc,
}

impl PropertiesFile {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.raw).to_string()
    }
}

pub fn new_version_id(now: u64) -> String {
    format!("rp-{}", make_uuidv7(now))
}

pub fn new_snapshot_id(now: u64) -> String {
    format!("rp-snap-{}", make_uuidv7(now))
}

#[derive(Debug, Clone)]
pub enum ResourcepacksPlan {
    Upload {
        server_id: String,
        version: ResourcePackVersion,
        archive_bytes: Vec<u8>,
        new_revision: u64,
    },
    Activate {
        server_id: String,
        version_id: String,
        prompt: Option<String>,
        require_resource_pack: Option<bool>,
        base_sha256: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    ExternalUrlSet {
        server_id: String,
        external: ExternalPackConfig,
        base_sha256: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    Remove {
        server_id: String,
        version_id: String,
        new_revision: u64,
    },
    Rollback {
        server_id: String,
        snapshot_id: String,
        pre_snapshot_id: String,
        base_sha256: String,
        reason: String,
        new_revision: u64,
    },
    PropertiesApply {
        server_id: String,
        content: String,
        base_sha256: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcepacksOutcome {
    pub snapshot_id: Option<String>,
    pub restored_snapshot_id: Option<String>,
    pub version_id: Option<String>,
    pub properties_sha256: Option<String>,
    pub new_content_redacted: Option<String>,
    pub revision: u64,
}

#[derive(Debug)]
pub struct ResourcepacksManager {
    root: PathBuf,
    server_dirs: HashMap<String, PathBuf>,
    public_origin: String,
    external_fetch_enabled: bool,
    external_hosts: Vec<String>,
}

impl Default for ResourcepacksManager {
    fn default() -> Self {
        Self {
            root: PathBuf::from("data/server"),
            server_dirs: HashMap::new(),
            public_origin: "http://127.0.0.1:8787".into(),
            external_fetch_enabled: false,
            external_hosts: vec!["github.com".into()],
        }
    }
}

fn reject_symlink_dir(path: &Path, label: &str) -> Result<(), ResourcepacksError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ResourcepacksError::conflict(format!(
                    "refusing symlinked {label}"
                )));
            }
            if !meta.is_dir() {
                return Err(ResourcepacksError::conflict(format!(
                    "{label} is not a directory"
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ResourcepacksError::internal(e.to_string())),
    }
}

fn reject_symlink_and_hardlink_file(path: &Path, label: &str) -> Result<bool, ResourcepacksError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ResourcepacksError::conflict(format!(
            "refusing symlinked {label}"
        ))),
        Ok(meta) if !meta.is_file() => Err(ResourcepacksError::conflict(format!(
            "{label} is not a regular file"
        ))),
        Ok(meta) => {
            if unix_nlink(&meta) > 1 {
                return Err(ResourcepacksError::conflict(format!(
                    "refusing hardlinked {label}"
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ResourcepacksError::internal(e.to_string())),
    }
}

fn check_parent_components(root: &Path, server_dir: &Path) -> Result<(), ResourcepacksError> {
    reject_symlink_dir(root, "resource data root")?;
    reject_symlink_dir(server_dir, "server data directory")?;
    if let Some(parent) = server_dir.parent()
        && parent != root
    {
        reject_symlink_dir(parent, "server parent directory")?;
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), ResourcepacksError> {
    let handle = fs::File::open(dir).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
    handle
        .sync_all()
        .map_err(|e| ResourcepacksError::internal(e.to_string()))
}

#[cfg(unix)]
fn set_file_permissions(file: &fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_file_permissions(_file: &fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn unix_file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn unix_file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn unix_nlink(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}

#[cfg(not(unix))]
fn unix_nlink(_meta: &fs::Metadata) -> u64 {
    1
}

fn write_atomic_mode_preserving(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ResourcepacksError> {
    fs::create_dir_all(dir).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
    reject_symlink_dir(dir, "properties parent directory")?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".server.properties.tmp-{}-{nanos}",
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
    let write_res = f
        .write_all(bytes)
        .and_then(|_| set_file_permissions(&f, mode))
        .and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ResourcepacksError::internal(e.to_string()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ResourcepacksError::internal(e.to_string()));
    }
    sync_dir(dir)?;
    Ok(())
}

impl ResourcepacksManager {
    pub fn configure(
        &mut self,
        root: &Path,
        public_origin: &str,
        external_fetch_enabled: bool,
        external_hosts: &[String],
    ) {
        self.root = root.to_path_buf();
        self.public_origin = public_origin.trim_end_matches('/').to_string();
        self.external_fetch_enabled = external_fetch_enabled;
        self.external_hosts = external_hosts.to_vec();
        let _ = fs::create_dir_all(root);
    }

    pub fn configure_server_dirs(&mut self, server_dirs: HashMap<String, PathBuf>) {
        self.server_dirs = server_dirs;
    }

    pub fn root(&self) -> PathBuf {
        self.root.clone()
    }

    pub fn external_fetch_enabled(&self) -> bool {
        self.external_fetch_enabled
    }

    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    pub fn external_host_allowlist(&self) -> &[String] {
        &self.external_hosts
    }

    pub fn server_properties_path(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        Ok(self.server_dir(server_id)?.join("server.properties"))
    }

    fn server_dir(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        let server_id = validate_server_id(server_id)?;
        if let Some(dir) = self.server_dirs.get(&server_id) {
            return Ok(dir.clone());
        }
        Ok(self.root.join(server_id))
    }

    fn manager_dir(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        let server_id = validate_server_id(server_id)?;
        Ok(self.root.join("resourcepacks").join(server_id))
    }

    fn state_path(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        Ok(self.manager_dir(server_id)?.join("state.json"))
    }

    fn versions_dir(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        Ok(self.manager_dir(server_id)?.join("versions"))
    }

    fn snapshots_dir(&self, server_id: &str) -> Result<PathBuf, ResourcepacksError> {
        Ok(self.manager_dir(server_id)?.join("snapshots"))
    }

    pub fn version_path(
        &self,
        server_id: &str,
        version_id: &str,
    ) -> Result<PathBuf, ResourcepacksError> {
        validate_version_id(version_id)?;
        Ok(self
            .versions_dir(server_id)?
            .join(format!("{version_id}.zip")))
    }

    pub fn hosted_download_path(version_id: &str) -> String {
        format!("/resource-packs/{version_id}/download")
    }

    pub fn hosted_download_url(&self, version_id: &str) -> String {
        format!(
            "{}/resource-packs/{version_id}/download",
            self.public_origin
        )
    }

    pub fn manifest_revisions(&self) -> HashMap<String, u64> {
        let mut out = HashMap::new();
        let dir = self.root.join("resourcepacks");
        let Ok(entries) = fs::read_dir(&dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if validate_server_id(&name).is_err() {
                continue;
            }
            if let Ok(state) = self.state(&name) {
                out.insert(name, state.revision.max(1));
            }
        }
        out
    }

    pub fn state(&self, server_id: &str) -> Result<ResourcepacksState, ResourcepacksError> {
        let server_id = validate_server_id(server_id)?;
        let path = self.state_path(&server_id)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ResourcepacksError::conflict(
                    "refusing symlinked resourcepacks manifest",
                ));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(ResourcepacksError::conflict(
                    "resourcepacks manifest is not a regular file",
                ));
            }
            _ => {}
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            let mut state: ResourcepacksState = serde_json::from_str(&raw)
                .map_err(|_| ResourcepacksError::conflict("resourcepacks state is corrupt"))?;
            if !state.server_id.is_empty() && state.server_id != server_id {
                return Err(ResourcepacksError::conflict(
                    "resourcepacks manifest belongs to another server",
                ));
            }
            state.server_id = server_id;
            state.revision = state.revision.max(1);
            return Ok(state);
        }
        Ok(ResourcepacksState {
            server_id,
            ..Default::default()
        })
    }

    fn persist_state(
        &self,
        server_id: &str,
        state: &ResourcepacksState,
    ) -> Result<(), ResourcepacksError> {
        let dir = self.manager_dir(server_id)?;
        fs::create_dir_all(&dir).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        let raw = serde_json::to_vec_pretty(state)
            .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        let path = dir.join("state.json");
        reject_symlink_and_hardlink_file(&path, "resourcepacks manifest")?;
        write_atomic_mode_preserving(&dir, &path, &raw, 0o644)
    }

    pub fn read_properties(&self, server_id: &str) -> Result<PropertiesFile, ResourcepacksError> {
        let server_id = validate_server_id(server_id)?;
        let server_dir = self.server_dir(&server_id)?;
        let path = server_dir.join("server.properties");
        check_parent_components(&self.root, &server_dir)?;
        let existed = reject_symlink_and_hardlink_file(&path, "server.properties")?;
        if !existed {
            return Ok(PropertiesFile {
                path,
                exists: false,
                raw: Vec::new(),
                sha256: sha256_hex(&[]),
                mode: 0o644,
                doc: PropertiesDoc::parse(""),
            });
        }
        let meta =
            fs::symlink_metadata(&path).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        let mode = unix_file_mode(&meta);
        let raw = fs::read(&path).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        if raw.len() > 4 * 1024 * 1024 {
            return Err(ResourcepacksError::conflict(
                "server.properties exceeds the 4 MiB cap",
            ));
        }
        if raw.contains(&0) {
            return Err(ResourcepacksError::conflict(
                "server.properties contains NUL bytes",
            ));
        }
        let doc = {
            let text = std::str::from_utf8(&raw).map_err(|_| {
                ResourcepacksError::conflict("server.properties is not valid UTF-8")
            })?;
            PropertiesDoc::parse(text)
        };
        let sha256 = sha256_hex(&raw);
        Ok(PropertiesFile {
            path,
            exists: true,
            raw,
            sha256,
            mode,
            doc,
        })
    }

    pub fn write_properties(
        &self,
        server_id: &str,
        content: &str,
        mode: u32,
    ) -> Result<String, ResourcepacksError> {
        let server_dir = self.server_dir(server_id)?;
        fs::create_dir_all(&server_dir).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        check_parent_components(&self.root, &server_dir)?;
        let path = server_dir.join("server.properties");
        reject_symlink_and_hardlink_file(&path, "server.properties")?;
        if content.contains('\0') {
            return Err(ResourcepacksError::invalid(
                "server.properties content contains NUL bytes",
            ));
        }
        write_atomic_mode_preserving(&server_dir, &path, content.as_bytes(), mode)?;
        reject_symlink_and_hardlink_file(&path, "server.properties")?;
        Ok(sha256_hex(content.as_bytes()))
    }

    fn create_snapshot(
        &self,
        server_id: &str,
        snapshot_id: &str,
        reason: &str,
        props: &PropertiesFile,
        now: u64,
    ) -> Result<PropertySnapshotRecord, ResourcepacksError> {
        validate_snapshot_id(snapshot_id)?;
        let snap_dir = self.snapshots_dir(server_id)?.join(snapshot_id);
        fs::create_dir_all(&snap_dir).map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        reject_symlink_dir(&snap_dir, "snapshot directory")?;
        let bytes = if props.exists {
            props.raw.clone()
        } else {
            Vec::new()
        };
        let snapshot_file = snap_dir.join("server.properties");
        if fs::symlink_metadata(&snapshot_file)
            .map(|m| m.file_type().is_symlink() || unix_nlink(&m) > 1)
            .unwrap_or(false)
        {
            return Err(ResourcepacksError::conflict(
                "refusing unsafe snapshot file",
            ));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&snapshot_file)
            .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        f.write_all(&bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        let record = PropertySnapshotRecord {
            snapshot_id: snapshot_id.to_string(),
            server_id: server_id.to_string(),
            created_at_ms: now,
            reason: reason.to_string(),
            properties_sha256: sha256_hex(&bytes),
            size_bytes: bytes.len() as u64,
            mode: if props.exists { props.mode } else { 0o644 },
        };
        let raw = serde_json::to_vec_pretty(&record)
            .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
        let manifest = snap_dir.join("manifest.json");
        reject_symlink_and_hardlink_file(&manifest, "snapshot manifest")?;
        write_atomic_mode_preserving(&snap_dir, &manifest, &raw, 0o644)?;
        Ok(record)
    }

    pub fn verify_snapshot(
        &self,
        server_id: &str,
        snapshot_id: &str,
    ) -> Result<(PropertySnapshotRecord, Vec<u8>), ResourcepacksError> {
        validate_snapshot_id(snapshot_id)?;
        let snap_dir = self.snapshots_dir(server_id)?.join(snapshot_id);
        let manifest = snap_dir.join("manifest.json");
        reject_symlink_and_hardlink_file(&manifest, "snapshot manifest")?;
        let raw = fs::read_to_string(&manifest)
            .map_err(|_| ResourcepacksError::not_found("resource pack snapshot not found"))?;
        let record: PropertySnapshotRecord = serde_json::from_str(&raw)
            .map_err(|_| ResourcepacksError::conflict("snapshot manifest is corrupt"))?;
        if record.server_id != server_id || record.snapshot_id != snapshot_id {
            return Err(ResourcepacksError::conflict(
                "snapshot does not belong to this server",
            ));
        }
        let file = snap_dir.join("server.properties");
        reject_symlink_and_hardlink_file(&file, "snapshot server.properties")?;
        let bytes = fs::read(&file)
            .map_err(|_| ResourcepacksError::conflict("snapshot file is missing"))?;
        if bytes.len() as u64 != record.size_bytes || sha256_hex(&bytes) != record.properties_sha256
        {
            return Err(ResourcepacksError::conflict(
                "rollback snapshot bytes failed SHA-256 verification",
            ));
        }
        Ok((record, bytes))
    }

    fn snapshots_for(&self, server_id: &str) -> Vec<ResourcePackSnapshotSummary> {
        let root = self.snapshots_dir(server_id).unwrap_or_default();
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&root) else {
            return out;
        };
        for entry in entries.flatten() {
            let manifest = entry.path().join("manifest.json");
            let Ok(raw) = fs::read_to_string(&manifest) else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<PropertySnapshotRecord>(&raw) else {
                continue;
            };
            if record.server_id != server_id {
                continue;
            }
            out.push(ResourcePackSnapshotSummary {
                snapshot_id: record.snapshot_id,
                server_id: record.server_id,
                created_at_ms: record.created_at_ms,
                reason: record.reason,
                properties_sha256: record.properties_sha256,
                size_bytes: record.size_bytes,
            });
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.created_at_ms));
        out
    }

    pub fn view(&self, server_id: &str) -> Result<ResourcepacksView, ResourcepacksError> {
        let state = self.state(server_id)?;
        let props = self.read_properties(server_id)?;
        let properties_redacted = props.doc.redacted_text();
        let require_resource_pack = props
            .doc
            .get("require-resource-pack")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let versions = state
            .versions
            .values()
            .map(|v| ResourcePackVersionView {
                version_id: v.version_id.clone(),
                filename: v.filename.clone(),
                sha1: v.sha1.clone(),
                sha256: v.sha256.clone(),
                size_bytes: v.size_bytes,
                pack_format: v.pack_format,
                description: v.description.clone(),
                entry_count: v.entry_count,
                created_at_ms: v.created_at_ms,
                active: state.active_version_id.as_deref() == Some(v.version_id.as_str()),
                download_path: Self::hosted_download_path(&v.version_id),
                download_url: self.hosted_download_url(&v.version_id),
            })
            .collect();
        Ok(ResourcepacksView {
            server_id: state.server_id.clone(),
            revision: state.revision,
            state_sha256: state.state_sha256(),
            properties_path: props.path.display().to_string(),
            properties_exists: props.exists,
            properties_sha256: props.sha256,
            properties_redacted,
            active_version_id: state.active_version_id.clone(),
            external: state.external.clone(),
            require_resource_pack,
            resource_pack: props.doc.get("resource-pack"),
            resource_pack_sha1: props.doc.get("resource-pack-sha1"),
            resource_pack_prompt: props.doc.get("resource-pack-prompt"),
            external_fetch_enabled: self.external_fetch_enabled,
            external_host_allowlist: self.external_hosts.clone(),
            versions,
            snapshots: self.snapshots_for(server_id),
        })
    }

    pub fn download(
        &self,
        server_id: &str,
        version_id: &str,
    ) -> Result<(ResourcePackVersion, Vec<u8>), ResourcepacksError> {
        let state = self.state(server_id)?;
        validate_version_id(version_id)?;
        let Some(version) = state.versions.get(version_id).cloned() else {
            return Err(ResourcepacksError::not_found(
                "resource pack version not found",
            ));
        };
        let path = self.version_path(server_id, version_id)?;
        reject_symlink_and_hardlink_file(&path, "resource pack archive")?;
        let bytes = fs::read(&path)
            .map_err(|_| ResourcepacksError::not_found("resource pack archive is missing"))?;
        if bytes.len() as u64 != version.size_bytes || sha256_hex(&bytes) != version.sha256 {
            return Err(ResourcepacksError::conflict(
                "resource pack archive failed SHA-256 verification",
            ));
        }
        Ok((version, bytes))
    }

    pub fn find_version_server(
        &self,
        version_id: &str,
    ) -> Result<Option<String>, ResourcepacksError> {
        validate_version_id(version_id)?;
        let dir = self.root.join("resourcepacks");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(None);
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if validate_server_id(&name).is_err() {
                continue;
            }
            if let Ok(state) = self.state(&name)
                && state.versions.contains_key(version_id)
            {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }

    fn hosted_version_id_from_url(&self, url: &str, state: &ResourcepacksState) -> Option<String> {
        for id in state.versions.keys() {
            if url == self.hosted_download_url(id)
                || url.ends_with(&format!("/resource-packs/{id}/download"))
            {
                return Some(id.clone());
            }
        }
        None
    }

    pub fn validate_lockout_properties(
        &self,
        server_id: &str,
        doc: &PropertiesDoc,
        state: &ResourcepacksState,
    ) -> Result<(), ResourcepacksError> {
        let require = doc
            .get("require-resource-pack")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !require {
            return Ok(());
        }
        let url = doc
            .get("resource-pack")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ResourcepacksError::conflict(
                    "lockout guard: require-resource-pack=true requires a non-empty resource-pack URL",
                )
            })?;
        let sha1 = doc
            .get("resource-pack-sha1")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ResourcepacksError::conflict(
                    "lockout guard: require-resource-pack=true requires resource-pack-sha1",
                )
            })?;
        if !is_sha1_hex(&sha1) {
            return Err(ResourcepacksError::conflict(
                "lockout guard: resource-pack-sha1 must be a valid 40-hex SHA-1 digest",
            ));
        }
        if let Some(version_id) = self.hosted_version_id_from_url(&url, state) {
            let Some(version) = state.versions.get(&version_id) else {
                return Err(ResourcepacksError::conflict(
                    "lockout guard: hosted resource pack version is unknown",
                ));
            };
            if !url.starts_with(&self.public_origin) && !url.starts_with("https://") {
                return Err(ResourcepacksError::conflict(
                    "lockout guard: hosted resource pack URL is not valid",
                ));
            }
            if version.sha1 != sha1 {
                return Err(ResourcepacksError::conflict(
                    "lockout guard: resource-pack-sha1 does not match the active hosted version",
                ));
            }
            let path = self.version_path(server_id, &version_id)?;
            reject_symlink_and_hardlink_file(&path, "resource pack archive")?;
            let bytes = fs::read(&path).map_err(|_| {
                ResourcepacksError::conflict(
                    "lockout guard: active hosted resource pack archive is missing",
                )
            })?;
            if sha256_hex(&bytes) != version.sha256 {
                return Err(ResourcepacksError::conflict(
                    "lockout guard: active hosted resource pack archive failed integrity verification",
                ));
            }
            validate_resource_pack_archive(&version.filename, &bytes).map_err(|e| {
                ResourcepacksError::conflict(format!(
                    "lockout guard: active hosted resource pack is invalid: {}",
                    e.message
                ))
            })?;
            return Ok(());
        }
        parse_https_url(&url, &self.external_hosts).map_err(|e| {
            ResourcepacksError::conflict(format!(
                "lockout guard: resource-pack URL is not valid: {}",
                e.message
            ))
        })?;
        let Some(external) = state.external.as_ref() else {
            return Err(ResourcepacksError::conflict(
                "lockout guard: require-resource-pack=true requires a verified external pack (enable external fetch and upload a verified archive)",
            ));
        };
        if external.url != url {
            return Err(ResourcepacksError::conflict(
                "lockout guard: resource-pack URL does not match the verified external pack",
            ));
        }
        if !external.verified {
            return Err(ResourcepacksError::conflict(
                "lockout guard: external resource pack is not verified; fetch is disabled or archive validation has not run",
            ));
        }
        if external.sha1.as_deref() != Some(sha1.as_str()) {
            return Err(ResourcepacksError::conflict(
                "lockout guard: resource-pack-sha1 does not match the verified external pack",
            ));
        }
        Ok(())
    }

    fn build_changes(
        base: &PropertiesDoc,
        changes: &BTreeMap<String, Option<String>>,
        include: &[String],
    ) -> Vec<PropertiesChange> {
        let mut out = Vec::new();
        for key in ALLOWED_PROPERTY_KEYS {
            if !include.is_empty() && !include.iter().any(|k| k == key) {
                continue;
            }
            if let Some(update) = changes.get(key) {
                let before = base.get(key);
                let after = update.clone();
                if before != after {
                    out.push(PropertiesChange {
                        key: key.to_string(),
                        before,
                        after,
                    });
                }
            }
        }
        out
    }

    fn preview_from_parts(
        &self,
        server_id: &str,
        base: &PropertiesFile,
        after_doc: &PropertiesDoc,
        changes: Vec<PropertiesChange>,
        warnings: Vec<String>,
    ) -> PropertiesPreview {
        let after_text = after_doc.render();
        let new_sha256 = sha256_hex(after_text.as_bytes());
        let diff: Vec<String> = changes
            .iter()
            .map(|c| {
                format!(
                    "{}: {} -> {}",
                    c.key,
                    c.before.as_deref().unwrap_or("<unset>"),
                    c.after.as_deref().unwrap_or("<removed>")
                )
            })
            .collect();
        PropertiesPreview {
            server_id: server_id.to_string(),
            base_sha256: base.sha256.clone(),
            new_sha256,
            valid: true,
            changes,
            diff_before: base.doc.redacted_text(),
            diff_after: after_doc.redacted_text(),
            diff,
            warnings,
        }
    }

    pub fn preview_properties(
        &self,
        server_id: &str,
        patch: &ServerPropertiesPatch,
        base_sha256: &str,
    ) -> Result<PropertiesPreview, ResourcepacksError> {
        let server_id = validate_server_id(server_id)?;
        let state = self.state(&server_id)?;
        let base = self.read_properties(&server_id)?;
        if base.sha256 != base_sha256 {
            return Err(ResourcepacksError::conflict(
                "base_sha256 does not match the current server.properties",
            ));
        }
        self.validate_lockout_properties(&server_id, &base.doc, &state)?;
        let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
        if let Some(url) = &patch.resource_pack {
            let trimmed = url.trim();
            if trimmed.is_empty() {
                changes.insert("resource-pack".into(), Some(String::new()));
            } else if trimmed == self.hosted_download_url_for_known(&state, trimmed) {
                parse_https_url(trimmed, &self.external_hosts).or_else(|_| {
                    if trimmed.starts_with(&self.public_origin) {
                        Ok(ValidatedUrl {
                            url: trimmed.to_string(),
                            host: String::new(),
                            port: 443,
                            path_and_query: String::new(),
                        })
                    } else {
                        Err(ResourcepacksError::invalid(
                            "resource pack URL is not valid",
                        ))
                    }
                })?;
                validate_property_value("resource-pack", trimmed)?;
                changes.insert("resource-pack".into(), Some(trimmed.to_string()));
            } else {
                let parsed = parse_https_url(trimmed, &self.external_hosts)?;
                validate_property_value("resource-pack", &parsed.url)?;
                changes.insert("resource-pack".into(), Some(parsed.url));
            }
        }
        if let Some(sha1) = &patch.resource_pack_sha1 {
            let value = validate_property_value("resource-pack-sha1", sha1)?;
            changes.insert(
                "resource-pack-sha1".into(),
                if value.is_empty() { None } else { Some(value) },
            );
        }
        if let Some(prompt) = &patch.resource_pack_prompt {
            if prompt.is_empty() {
                changes.insert("resource-pack-prompt".into(), None);
            } else {
                let value = validate_property_value("resource-pack-prompt", prompt)?;
                changes.insert("resource-pack-prompt".into(), Some(value));
            }
        }
        if let Some(require) = patch.require_resource_pack {
            changes.insert(
                "require-resource-pack".into(),
                Some(if require { "true" } else { "false" }.to_string()),
            );
        }
        let after_doc = base.doc.apply_changes(&changes);
        let mut after_state = state.clone();
        if let Some(url) = after_doc.get("resource-pack") {
            if self.hosted_version_id_from_url(&url, &state).is_some() {
                after_state.active_version_id = self.hosted_version_id_from_url(&url, &state);
                after_state.external = None;
            } else if let Some(ext) = after_state.external.as_mut() {
                ext.url = url.trim().to_string();
            }
        }
        self.validate_lockout_properties(&server_id, &after_doc, &after_state)?;
        let changes = Self::build_changes(&base.doc, &changes, &[]);
        Ok(self.preview_from_parts(&server_id, &base, &after_doc, changes, Vec::new()))
    }

    fn hosted_download_url_for_known(&self, state: &ResourcepacksState, url: &str) -> String {
        if self.hosted_version_id_from_url(url, state).is_some() {
            url.to_string()
        } else {
            String::new()
        }
    }

    pub fn compute_activate(
        &self,
        server_id: &str,
        version_id: &str,
        prompt: Option<&str>,
        require_resource_pack: Option<bool>,
        base_sha256: &str,
    ) -> Result<
        (
            PropertiesFile,
            PropertiesDoc,
            ResourcepacksState,
            ResourcePackVersion,
        ),
        ResourcepacksError,
    > {
        let server_id = validate_server_id(server_id)?;
        validate_version_id(version_id)?;
        let state = self.state(&server_id)?;
        let Some(version) = state.versions.get(version_id).cloned() else {
            return Err(ResourcepacksError::not_found(
                "resource pack version not found",
            ));
        };
        let base = self.read_properties(&server_id)?;
        if base.sha256 != base_sha256 {
            return Err(ResourcepacksError::conflict(
                "base_sha256 does not match the current server.properties",
            ));
        }
        self.validate_lockout_properties(&server_id, &base.doc, &state)?;
        let url = self.hosted_download_url(version_id);
        let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
        changes.insert("resource-pack".into(), Some(url));
        changes.insert("resource-pack-sha1".into(), Some(version.sha1.clone()));
        if let Some(prompt) = prompt {
            if prompt.is_empty() {
                changes.insert("resource-pack-prompt".into(), None);
            } else {
                changes.insert(
                    "resource-pack-prompt".into(),
                    Some(validate_property_value("resource-pack-prompt", prompt)?),
                );
            }
        }
        if let Some(require) = require_resource_pack {
            changes.insert(
                "require-resource-pack".into(),
                Some(if require { "true" } else { "false" }.to_string()),
            );
        }
        let after_doc = base.doc.apply_changes(&changes);
        let mut after_state = state.clone();
        after_state.active_version_id = Some(version_id.to_string());
        after_state.external = None;
        self.validate_lockout_properties(&server_id, &after_doc, &after_state)?;
        Ok((base, after_doc, after_state, version))
    }

    pub fn compute_external(
        &self,
        server_id: &str,
        raw_url: &str,
        sha1: Option<&str>,
        prompt: Option<&str>,
        require_resource_pack: Option<bool>,
        base_sha256: &str,
    ) -> Result<
        (
            PropertiesFile,
            PropertiesDoc,
            ResourcepacksState,
            ExternalPackConfig,
        ),
        ResourcepacksError,
    > {
        let server_id = validate_server_id(server_id)?;
        let parsed = parse_https_url(raw_url, &self.external_hosts)?;
        let provided_sha1 = match sha1 {
            Some(s) if !s.trim().is_empty() => {
                let s = s.trim();
                if !is_sha1_hex(s) {
                    return Err(ResourcepacksError::invalid(
                        "resource-pack-sha1 must be a 40-hex SHA-1 digest",
                    ));
                }
                Some(s.to_ascii_lowercase())
            }
            _ => None,
        };
        let prompt_value = match prompt {
            Some(p) if !p.is_empty() => Some(validate_property_value("resource-pack-prompt", p)?),
            Some(_) => Some(String::new()),
            None => None,
        };
        let state = self.state(&server_id)?;
        let base = self.read_properties(&server_id)?;
        if base.sha256 != base_sha256 {
            return Err(ResourcepacksError::conflict(
                "base_sha256 does not match the current server.properties",
            ));
        }
        self.validate_lockout_properties(&server_id, &base.doc, &state)?;
        let mut verified = false;
        let mut effective_sha1 = provided_sha1;
        let mut pack_format = None;
        let mut description = None;
        let mut size_bytes = None;
        if self.external_fetch_enabled {
            let (bytes, final_url) =
                fetch_external_archive(&parsed.url, &self.external_hosts, MAX_FETCH_BYTES)?;
            let validated = validate_resource_pack_archive("external-resource-pack.zip", &bytes)?;
            if let Some(expected) = &effective_sha1
                && *expected != validated.sha1
            {
                return Err(ResourcepacksError::invalid(
                    "external resource pack SHA-1 mismatch",
                ));
            }
            effective_sha1 = Some(validated.sha1.clone());
            verified = true;
            pack_format = Some(validated.pack_format);
            description = Some(validated.description);
            size_bytes = Some(validated.size_bytes);
            if final_url.url != parsed.url {
                // keep original URL for server.properties; redirects were revalidated
            }
        }
        let existing_require = base
            .doc
            .get("require-resource-pack")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let effective_require = require_resource_pack.unwrap_or(existing_require);
        if effective_require && !verified {
            return Err(ResourcepacksError::conflict(
                "lockout guard: require-resource-pack=true requires a verified external pack; enable external fetch and verify the archive",
            ));
        }
        let external = ExternalPackConfig {
            url: parsed.url.clone(),
            sha1: effective_sha1.clone(),
            prompt: prompt_value.clone(),
            require_resource_pack,
            verified,
            pack_format,
            description,
            size_bytes,
        };
        let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
        changes.insert("resource-pack".into(), Some(parsed.url.clone()));
        changes.insert("resource-pack-sha1".into(), effective_sha1.clone());
        if let Some(p) = prompt {
            if p.is_empty() {
                changes.insert("resource-pack-prompt".into(), None);
            } else {
                changes.insert("resource-pack-prompt".into(), prompt_value.clone());
            }
        }
        if let Some(require) = require_resource_pack {
            changes.insert(
                "require-resource-pack".into(),
                Some(if require { "true" } else { "false" }.to_string()),
            );
        }
        let after_doc = base.doc.apply_changes(&changes);
        let mut after_state = state.clone();
        after_state.external = Some(external.clone());
        after_state.active_version_id = None;
        self.validate_lockout_properties(&server_id, &after_doc, &after_state)?;
        Ok((base, after_doc, after_state, external))
    }

    pub fn compute_rollback(
        &self,
        server_id: &str,
        snapshot_id: &str,
        base_sha256: &str,
    ) -> Result<
        (
            PropertiesFile,
            PropertiesDoc,
            ResourcepacksState,
            PropertySnapshotRecord,
            Vec<u8>,
        ),
        ResourcepacksError,
    > {
        let server_id = validate_server_id(server_id)?;
        let state = self.state(&server_id)?;
        let (record, bytes) = self.verify_snapshot(&server_id, snapshot_id)?;
        let base = self.read_properties(&server_id)?;
        if base.sha256 != base_sha256 {
            return Err(ResourcepacksError::conflict(
                "base_sha256 does not match the current server.properties",
            ));
        }
        self.validate_lockout_properties(&server_id, &base.doc, &state)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            ResourcepacksError::conflict("snapshot server.properties is not valid UTF-8")
        })?;
        let restored_doc = PropertiesDoc::parse(text);
        let mut after_state = state.clone();
        if let Some(url) = restored_doc.get("resource-pack") {
            if let Some(vid) = self.hosted_version_id_from_url(&url, &state) {
                after_state.active_version_id = Some(vid);
                after_state.external = None;
            } else {
                after_state.active_version_id = None;
                if let Some(ext) = after_state.external.as_mut() {
                    ext.url = url.trim().to_string();
                }
            }
        } else {
            after_state.active_version_id = None;
            after_state.external = None;
        }
        self.validate_lockout_properties(&server_id, &restored_doc, &after_state)?;
        Ok((base, restored_doc, after_state, record, bytes))
    }

    pub fn preview_activate(
        &self,
        server_id: &str,
        version_id: &str,
        prompt: Option<&str>,
        require_resource_pack: Option<bool>,
        base_sha256: &str,
    ) -> Result<PropertiesPreview, ResourcepacksError> {
        let (base, after_doc, _state, _version) = self.compute_activate(
            server_id,
            version_id,
            prompt,
            require_resource_pack,
            base_sha256,
        )?;
        let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
        changes.insert("resource-pack".into(), after_doc.get("resource-pack"));
        changes.insert(
            "resource-pack-sha1".into(),
            after_doc.get("resource-pack-sha1"),
        );
        if prompt.is_some() {
            changes.insert(
                "resource-pack-prompt".into(),
                after_doc.get("resource-pack-prompt"),
            );
        }
        if require_resource_pack.is_some() {
            changes.insert(
                "require-resource-pack".into(),
                after_doc.get("require-resource-pack"),
            );
        }
        let changes = Self::build_changes(&base.doc, &changes, &[]);
        Ok(self.preview_from_parts(server_id, &base, &after_doc, changes, Vec::new()))
    }

    pub fn preview_external(
        &self,
        server_id: &str,
        raw_url: &str,
        sha1: Option<&str>,
        prompt: Option<&str>,
        require_resource_pack: Option<bool>,
        base_sha256: &str,
    ) -> Result<PropertiesPreview, ResourcepacksError> {
        let (base, after_doc, _state, external) = self.compute_external(
            server_id,
            raw_url,
            sha1,
            prompt,
            require_resource_pack,
            base_sha256,
        )?;
        let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
        changes.insert("resource-pack".into(), Some(external.url.clone()));
        changes.insert("resource-pack-sha1".into(), external.sha1.clone());
        if prompt.is_some() {
            changes.insert(
                "resource-pack-prompt".into(),
                after_doc.get("resource-pack-prompt"),
            );
        }
        if require_resource_pack.is_some() {
            changes.insert(
                "require-resource-pack".into(),
                after_doc.get("require-resource-pack"),
            );
        }
        let changes = Self::build_changes(&base.doc, &changes, &[]);
        Ok(self.preview_from_parts(server_id, &base, &after_doc, changes, Vec::new()))
    }

    pub fn apply_plan(
        &self,
        plan: &ResourcepacksPlan,
    ) -> Result<ResourcepacksOutcome, ResourcepacksError> {
        let now = now_ms();
        match plan {
            ResourcepacksPlan::Upload {
                server_id,
                version,
                archive_bytes,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let dir = self.versions_dir(&server_id)?;
                fs::create_dir_all(&dir)
                    .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
                reject_symlink_dir(&dir, "resource packs versions directory")?;
                let path = self.version_path(&server_id, &version.version_id)?;
                if fs::symlink_metadata(&path).is_ok() {
                    return Err(ResourcepacksError::conflict(
                        "resource pack version file already exists",
                    ));
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
                let res = f
                    .write_all(archive_bytes)
                    .and_then(|_| f.sync_all())
                    .and_then(|_| set_file_permissions(&f, 0o444));
                drop(f);
                if let Err(e) = res {
                    let _ = fs::remove_file(&path);
                    return Err(ResourcepacksError::internal(e.to_string()));
                }
                let _ = sync_dir(&dir);
                let mut state = self.state(&server_id)?;
                state
                    .versions
                    .insert(version.version_id.clone(), version.clone());
                state.revision = *new_revision;
                if let Err(e) = self.persist_state(&server_id, &state) {
                    let _ = fs::remove_file(&path);
                    return Err(e);
                }
                Ok(ResourcepacksOutcome {
                    snapshot_id: None,
                    restored_snapshot_id: None,
                    version_id: Some(version.version_id.clone()),
                    properties_sha256: None,
                    new_content_redacted: None,
                    revision: *new_revision,
                })
            }
            ResourcepacksPlan::Activate {
                server_id,
                version_id,
                prompt,
                require_resource_pack,
                base_sha256,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let state = self.state(&server_id)?;
                let Some(version) = state.versions.get(version_id).cloned() else {
                    return Err(ResourcepacksError::not_found(
                        "resource pack version not found",
                    ));
                };
                let base = self.read_properties(&server_id)?;
                if base.sha256 != *base_sha256 {
                    return Err(ResourcepacksError::conflict(
                        "base_sha256 does not match the current server.properties",
                    ));
                }
                self.validate_lockout_properties(&server_id, &base.doc, &state)?;
                let url = self.hosted_download_url(version_id);
                let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
                changes.insert("resource-pack".into(), Some(url));
                changes.insert("resource-pack-sha1".into(), Some(version.sha1.clone()));
                if let Some(prompt) = prompt {
                    if prompt.is_empty() {
                        changes.insert("resource-pack-prompt".into(), None);
                    } else {
                        changes.insert(
                            "resource-pack-prompt".into(),
                            Some(validate_property_value("resource-pack-prompt", prompt)?),
                        );
                    }
                }
                if let Some(require) = require_resource_pack {
                    changes.insert(
                        "require-resource-pack".into(),
                        Some(if *require { "true" } else { "false" }.to_string()),
                    );
                }
                let after_doc = base.doc.apply_changes(&changes);
                let mut after_state = state.clone();
                after_state.active_version_id = Some(version_id.clone());
                after_state.external = None;
                self.validate_lockout_properties(&server_id, &after_doc, &after_state)?;
                self.create_snapshot(&server_id, snapshot_id, reason, &base, now)?;
                let new_content = after_doc.render();
                let new_sha = self.write_properties(&server_id, &new_content, base.mode)?;
                after_state.revision = *new_revision;
                self.persist_state(&server_id, &after_state)?;
                Ok(ResourcepacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    restored_snapshot_id: None,
                    version_id: Some(version_id.clone()),
                    properties_sha256: Some(new_sha),
                    new_content_redacted: Some(after_doc.redacted_text()),
                    revision: *new_revision,
                })
            }
            ResourcepacksPlan::ExternalUrlSet {
                server_id,
                external,
                base_sha256,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let state = self.state(&server_id)?;
                let base = self.read_properties(&server_id)?;
                if base.sha256 != *base_sha256 {
                    return Err(ResourcepacksError::conflict(
                        "base_sha256 does not match the current server.properties",
                    ));
                }
                self.validate_lockout_properties(&server_id, &base.doc, &state)?;
                let mut changes: BTreeMap<String, Option<String>> = BTreeMap::new();
                changes.insert("resource-pack".into(), Some(external.url.clone()));
                if let Some(sha1) = &external.sha1 {
                    changes.insert("resource-pack-sha1".into(), Some(sha1.clone()));
                } else {
                    changes.insert("resource-pack-sha1".into(), None);
                }
                if let Some(prompt) = &external.prompt {
                    if prompt.is_empty() {
                        changes.insert("resource-pack-prompt".into(), None);
                    } else {
                        changes.insert(
                            "resource-pack-prompt".into(),
                            Some(validate_property_value("resource-pack-prompt", prompt)?),
                        );
                    }
                }
                if let Some(req) = external.require_resource_pack {
                    changes.insert(
                        "require-resource-pack".into(),
                        Some(if req { "true" } else { "false" }.into()),
                    );
                }
                let after_doc = base.doc.apply_changes(&changes);
                let mut after_state = state.clone();
                after_state.external = Some(external.clone());
                after_state.active_version_id = None;
                self.validate_lockout_properties(&server_id, &after_doc, &after_state)?;
                self.create_snapshot(&server_id, snapshot_id, reason, &base, now)?;
                let new_content = after_doc.render();
                let new_sha = self.write_properties(&server_id, &new_content, base.mode)?;
                after_state.revision = *new_revision;
                self.persist_state(&server_id, &after_state)?;
                Ok(ResourcepacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    restored_snapshot_id: None,
                    version_id: after_state.active_version_id.clone(),
                    properties_sha256: Some(new_sha),
                    new_content_redacted: Some(after_doc.redacted_text()),
                    revision: *new_revision,
                })
            }
            ResourcepacksPlan::Remove {
                server_id,
                version_id,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let mut state = self.state(&server_id)?;
                if state.active_version_id.as_deref() == Some(version_id.as_str()) {
                    return Err(ResourcepacksError::conflict(
                        "cannot delete the currently active resource pack version; point server.properties elsewhere first",
                    ));
                }
                let props = self.read_properties(&server_id)?;
                if let Some(url) = props.doc.get("resource-pack")
                    && url.contains(&format!("/resource-packs/{version_id}/download"))
                {
                    return Err(ResourcepacksError::conflict(
                        "cannot delete a resource pack version referenced by server.properties",
                    ));
                }
                if !state.versions.contains_key(version_id) {
                    return Err(ResourcepacksError::not_found(
                        "resource pack version not found",
                    ));
                }
                let path = self.version_path(&server_id, version_id)?;
                reject_symlink_and_hardlink_file(&path, "resource pack archive")?;
                if path.is_file() {
                    fs::remove_file(&path)
                        .map_err(|e| ResourcepacksError::internal(e.to_string()))?;
                }
                state.versions.remove(version_id);
                state.revision = *new_revision;
                self.persist_state(&server_id, &state)?;
                Ok(ResourcepacksOutcome {
                    snapshot_id: None,
                    restored_snapshot_id: None,
                    version_id: Some(version_id.clone()),
                    properties_sha256: None,
                    new_content_redacted: None,
                    revision: *new_revision,
                })
            }
            ResourcepacksPlan::Rollback {
                server_id,
                snapshot_id,
                pre_snapshot_id,
                base_sha256,
                reason,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let state = self.state(&server_id)?;
                let (record, bytes) = self.verify_snapshot(&server_id, snapshot_id)?;
                let base = self.read_properties(&server_id)?;
                if base.sha256 != *base_sha256 {
                    return Err(ResourcepacksError::conflict(
                        "base_sha256 does not match the current server.properties",
                    ));
                }
                self.validate_lockout_properties(&server_id, &base.doc, &state)?;
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    ResourcepacksError::conflict("snapshot server.properties is not valid UTF-8")
                })?;
                let restored_doc = PropertiesDoc::parse(text);
                let mut after_state = state.clone();
                if let Some(url) = restored_doc.get("resource-pack") {
                    if let Some(vid) = self.hosted_version_id_from_url(&url, &state) {
                        after_state.active_version_id = Some(vid);
                        after_state.external = None;
                    } else {
                        after_state.active_version_id = None;
                        if let Some(ext) = after_state.external.as_mut() {
                            ext.url = url.trim().to_string();
                        }
                    }
                } else {
                    after_state.active_version_id = None;
                    after_state.external = None;
                }
                self.validate_lockout_properties(&server_id, &restored_doc, &after_state)?;
                self.create_snapshot(&server_id, pre_snapshot_id, reason, &base, now)?;
                let new_sha = self.write_properties(&server_id, text, record.mode)?;
                after_state.revision = *new_revision;
                self.persist_state(&server_id, &after_state)?;
                Ok(ResourcepacksOutcome {
                    snapshot_id: Some(pre_snapshot_id.clone()),
                    restored_snapshot_id: Some(snapshot_id.clone()),
                    version_id: after_state.active_version_id.clone(),
                    properties_sha256: Some(new_sha),
                    new_content_redacted: Some(restored_doc.redacted_text()),
                    revision: *new_revision,
                })
            }
            ResourcepacksPlan::PropertiesApply {
                server_id,
                content,
                base_sha256,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let server_id = validate_server_id(server_id)?;
                let state = self.state(&server_id)?;
                if content.contains('\0') {
                    return Err(ResourcepacksError::invalid(
                        "server.properties content contains NUL bytes",
                    ));
                }
                let base = self.read_properties(&server_id)?;
                if base.sha256 != *base_sha256 {
                    return Err(ResourcepacksError::conflict(
                        "base_sha256 does not match the current server.properties",
                    ));
                }
                let after_doc = PropertiesDoc::parse(content);
                self.validate_lockout_properties(&server_id, &after_doc, &state)?;
                self.create_snapshot(&server_id, snapshot_id, reason, &base, now)?;
                let new_sha = self.write_properties(&server_id, content, base.mode)?;
                Ok(ResourcepacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    restored_snapshot_id: None,
                    version_id: state.active_version_id.clone(),
                    properties_sha256: Some(new_sha),
                    new_content_redacted: Some(after_doc.redacted_text()),
                    revision: *new_revision,
                })
            }
        }
    }
}
