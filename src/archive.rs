//! Pure-Rust streaming ZIP safety spine shared by `.smod` validation and staging.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};

pub const MAX_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_EXPANDED_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 32_768;
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_COMPRESSION_RATIO: u64 = 100;
pub const MAX_PATH_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_compressed_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_ratio: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_compressed_bytes: MAX_COMPRESSED_BYTES,
            max_expanded_bytes: MAX_EXPANDED_BYTES,
            max_entries: MAX_ENTRIES,
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_ratio: MAX_COMPRESSION_RATIO,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    TooLarge(String),
    CapExceeded(String),
    InvalidFormat(String),
    UnsafePath(String),
    UnsafeEntry(String),
    ZipBomb(String),
    Io(String),
}

impl ArchiveError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge(_) => "payload_too_large",
            Self::CapExceeded(_) => "cap_exceeded",
            Self::InvalidFormat(_) => "invalid_archive",
            Self::UnsafePath(_) => "unsafe_archive_path",
            Self::UnsafeEntry(_) => "unsafe_archive_entry",
            Self::ZipBomb(_) => "zip_bomb_rejected",
            Self::Io(_) => "io_error",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::TooLarge(m)
            | Self::CapExceeded(m)
            | Self::InvalidFormat(m)
            | Self::UnsafePath(m)
            | Self::UnsafeEntry(m)
            | Self::ZipBomb(m)
            | Self::Io(m) => m,
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge(_) => 413,
            Self::Io(_) => 500,
            _ => 400,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub path: String,
    pub size_bytes: u64,
    pub compressed_bytes: u64,
    pub is_dir: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReport {
    pub entries: Vec<ArchiveEntry>,
    pub total_expanded_bytes: u64,
    pub archive_sha256: String,
}

#[derive(Debug, Clone)]
struct CentralEntry {
    name: String,
    normalized: String,
    is_dir: bool,
    method: u16,
    flags: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
}

fn le16(b: &[u8], off: usize) -> Result<u16, ArchiveError> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| ArchiveError::InvalidFormat("truncated archive header".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], off: usize) -> Result<u32, ArchiveError> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| ArchiveError::InvalidFormat("truncated archive header".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn validate_entry_path(raw: &[u8]) -> Result<(String, String, bool), ArchiveError> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| ArchiveError::UnsafePath("entry name is not UTF-8".into()))?;
    if s.is_empty() || s.len() > MAX_PATH_BYTES {
        return Err(ArchiveError::UnsafePath(
            "entry name is empty or too long".into(),
        ));
    }
    if s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return Err(ArchiveError::UnsafePath(
            "entry name contains NUL or control characters".into(),
        ));
    }
    if s.contains('\\') {
        return Err(ArchiveError::UnsafePath(
            "entry name contains a backslash".into(),
        ));
    }
    if s.starts_with('/') {
        return Err(ArchiveError::UnsafePath(
            "entry name is an absolute path".into(),
        ));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ArchiveError::UnsafePath(
            "entry name contains a drive letter".into(),
        ));
    }
    if s.contains(':') {
        return Err(ArchiveError::UnsafePath("entry name contains ':'".into()));
    }
    let is_dir = s.ends_with('/');
    let trimmed = if is_dir { &s[..s.len() - 1] } else { s };
    if trimmed.is_empty() {
        return Err(ArchiveError::UnsafePath("entry name is empty".into()));
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(ArchiveError::UnsafePath(
                "entry name contains an empty, '.' or '..' component".into(),
            ));
        }
        parts.push(part);
    }
    let normalized = parts.join("/");
    let lower = normalized.to_ascii_lowercase();
    if lower.ends_with(".zip") || lower.ends_with(".smod") {
        return Err(ArchiveError::UnsafeEntry(
            "nested .zip/.smod archives are not allowed".into(),
        ));
    }
    if lower.contains("wasm32-") {
        return Err(ArchiveError::UnsafeEntry(
            "wasm32 artifacts are not allowed in .smod".into(),
        ));
    }
    Ok((s.to_string(), normalized, is_dir))
}

fn reject_zip64_extra(extra: &[u8], context: &str) -> Result<(), ArchiveError> {
    let mut off = 0usize;
    while off + 4 <= extra.len() {
        let id = le16(extra, off)?;
        let len = le16(extra, off + 2)? as usize;
        off += 4;
        let end = off
            .checked_add(len)
            .ok_or_else(|| ArchiveError::InvalidFormat("extra field overflow".into()))?;
        if end > extra.len() {
            return Err(ArchiveError::InvalidFormat(format!(
                "truncated {context} extra field"
            )));
        }
        if id == 0x0001 {
            return Err(ArchiveError::InvalidFormat(
                "ZIP64 extra fields are rejected".into(),
            ));
        }
        off = end;
    }
    if off != extra.len() {
        return Err(ArchiveError::InvalidFormat(format!(
            "malformed {context} extra field"
        )));
    }
    Ok(())
}

fn parse_central_directory(
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<(Vec<CentralEntry>, usize), ArchiveError> {
    if (bytes.len() as u64) > limits.max_compressed_bytes {
        return Err(ArchiveError::TooLarge(format!(
            "archive exceeds compressed cap of {} bytes",
            limits.max_compressed_bytes
        )));
    }
    if bytes.len() < 22 {
        return Err(ArchiveError::InvalidFormat(
            "archive is shorter than an EOCD record".into(),
        ));
    }
    if bytes.get(0..4) != Some(b"PK\x03\x04") {
        return Err(ArchiveError::InvalidFormat(
            "archive does not start with a local file header".into(),
        ));
    }
    let min_eocd = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    let mut pos = bytes.len() - 22;
    loop {
        if le32(bytes, pos)? == 0x0605_4b50 {
            let comment_len = le16(bytes, pos + 20)? as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd = Some(pos);
                break;
            }
        }
        if pos == min_eocd {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd.ok_or_else(|| ArchiveError::InvalidFormat("EOCD not found".into()))?;
    if eocd >= 20 && le32(bytes, eocd - 20)? == 0x0706_4b50 {
        return Err(ArchiveError::InvalidFormat(
            "ZIP64 archives are rejected".into(),
        ));
    }
    let disk_no = le16(bytes, eocd + 4)?;
    let cd_disk = le16(bytes, eocd + 6)?;
    let disk_entries = le16(bytes, eocd + 8)?;
    let total_entries = le16(bytes, eocd + 10)?;
    let cd_size_raw = le32(bytes, eocd + 12)?;
    let cd_offset_raw = le32(bytes, eocd + 16)?;
    if disk_no != 0 || cd_disk != 0 {
        return Err(ArchiveError::InvalidFormat(
            "multi-disk archives are rejected".into(),
        ));
    }
    if disk_entries != total_entries {
        return Err(ArchiveError::InvalidFormat(
            "inconsistent central directory entry counts".into(),
        ));
    }
    if total_entries == 0xFFFF || cd_size_raw == 0xFFFF_FFFF || cd_offset_raw == 0xFFFF_FFFF {
        return Err(ArchiveError::InvalidFormat(
            "ZIP64 archive markers are rejected".into(),
        ));
    }
    let total_entries = total_entries as usize;
    if total_entries == 0 {
        return Err(ArchiveError::InvalidFormat("archive is empty".into()));
    }
    if total_entries > limits.max_entries {
        return Err(ArchiveError::CapExceeded(format!(
            "archive has {total_entries} entries; cap is {}",
            limits.max_entries
        )));
    }
    let cd_offset = cd_offset_raw as usize;
    let cd_size = cd_size_raw as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| ArchiveError::InvalidFormat("central directory overflow".into()))?;
    if cd_end > eocd || cd_offset > bytes.len() || cd_end > bytes.len() {
        return Err(ArchiveError::InvalidFormat(
            "central directory is out of bounds".into(),
        ));
    }
    let mut off = cd_offset;
    let mut entries = Vec::with_capacity(total_entries);
    let mut seen = HashSet::new();
    let mut seen_lower = HashSet::new();
    for _ in 0..total_entries {
        if off + 46 > cd_end {
            return Err(ArchiveError::InvalidFormat(
                "truncated central directory entry".into(),
            ));
        }
        if le32(bytes, off)? != 0x0201_4b50 {
            return Err(ArchiveError::InvalidFormat(
                "bad central directory signature".into(),
            ));
        }
        let version_needed = le16(bytes, off + 6)?;
        let flags = le16(bytes, off + 8)?;
        let method = le16(bytes, off + 10)?;
        let crc32 = le32(bytes, off + 16)?;
        let comp_raw = le32(bytes, off + 20)?;
        let uncomp_raw = le32(bytes, off + 24)?;
        let name_len = le16(bytes, off + 28)? as usize;
        let extra_len = le16(bytes, off + 30)? as usize;
        let comment_len = le16(bytes, off + 32)? as usize;
        let disk_start = le16(bytes, off + 34)?;
        let external_attrs = le32(bytes, off + 38)?;
        let local_offset_raw = le32(bytes, off + 42)?;
        let record_end = off + 46 + name_len + extra_len + comment_len;
        if record_end > cd_end {
            return Err(ArchiveError::InvalidFormat(
                "central directory entry is out of bounds".into(),
            ));
        }
        let name_raw = &bytes[off + 46..off + 46 + name_len];
        let extra = &bytes[off + 46 + name_len..off + 46 + name_len + extra_len];
        off = record_end;
        let (name, normalized, is_dir) = validate_entry_path(name_raw)?;
        if flags & 0x0001 != 0 || flags & 0x0040 != 0 || flags & 0x2000 != 0 {
            return Err(ArchiveError::UnsafeEntry(format!(
                "encrypted entry rejected: {normalized}"
            )));
        }
        if flags & !(0x0003 | 0x0008 | 0x0800) != 0 {
            return Err(ArchiveError::UnsafeEntry(format!(
                "unsupported ZIP flags on entry: {normalized}"
            )));
        }
        if method != 0 && method != 8 {
            return Err(ArchiveError::UnsafeEntry(format!(
                "unsupported compression method {method} on entry: {normalized}"
            )));
        }
        if disk_start != 0 && disk_start != 0xFFFF {
            return Err(ArchiveError::InvalidFormat(
                "multi-disk entries are rejected".into(),
            ));
        }
        if disk_start == 0xFFFF
            || comp_raw == 0xFFFF_FFFF
            || uncomp_raw == 0xFFFF_FFFF
            || local_offset_raw == 0xFFFF_FFFF
            || version_needed >= 45
        {
            return Err(ArchiveError::InvalidFormat(
                "ZIP64 fields are rejected".into(),
            ));
        }
        reject_zip64_extra(extra, "central directory")?;
        let compressed_size = comp_raw as u64;
        let uncompressed_size = uncomp_raw as u64;
        let local_offset = local_offset_raw as u64;
        if uncompressed_size > limits.max_entry_bytes {
            return Err(ArchiveError::CapExceeded(format!(
                "entry {normalized} exceeds the per-entry expanded cap"
            )));
        }
        if compressed_size == 0 && uncompressed_size > 0 {
            return Err(ArchiveError::ZipBomb(format!(
                "entry {normalized} has zero compressed size but expanded content"
            )));
        }
        if compressed_size > 0
            && uncompressed_size > compressed_size.saturating_mul(limits.max_ratio)
        {
            return Err(ArchiveError::ZipBomb(format!(
                "entry {normalized} exceeds the {}:1 compression ratio cap",
                limits.max_ratio
            )));
        }
        if is_dir && (compressed_size != 0 || uncompressed_size != 0) {
            return Err(ArchiveError::UnsafeEntry(format!(
                "directory entry carries data: {normalized}"
            )));
        }
        let unix_mode = (external_attrs >> 16) & 0xFFFF;
        if unix_mode != 0 {
            let kind = unix_mode & 0o170000;
            match kind {
                0o100000 => {
                    if is_dir {
                        return Err(ArchiveError::UnsafeEntry(format!(
                            "regular file marked as directory: {normalized}"
                        )));
                    }
                }
                0o040000 => {
                    if !is_dir {
                        return Err(ArchiveError::UnsafeEntry(format!(
                            "directory entry missing trailing '/': {normalized}"
                        )));
                    }
                }
                0o120000 => {
                    return Err(ArchiveError::UnsafeEntry(format!(
                        "symlink entry rejected: {normalized}"
                    )));
                }
                _ => {
                    return Err(ArchiveError::UnsafeEntry(format!(
                        "non-regular entry rejected: {normalized}"
                    )));
                }
            }
        }
        let dos_attrs = external_attrs & 0xFF;
        if dos_attrs & 0x10 != 0 && !is_dir {
            return Err(ArchiveError::UnsafeEntry(format!(
                "directory attribute without trailing '/': {normalized}"
            )));
        }
        if !seen.insert(normalized.clone()) || !seen_lower.insert(normalized.to_ascii_lowercase()) {
            return Err(ArchiveError::UnsafeEntry(format!(
                "duplicate entry name: {normalized}"
            )));
        }
        entries.push(CentralEntry {
            name,
            normalized,
            is_dir,
            method,
            flags,
            crc32,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
    }
    if off != cd_end {
        return Err(ArchiveError::InvalidFormat(
            "trailing bytes inside central directory".into(),
        ));
    }
    Ok((entries, cd_offset))
}

fn data_range(
    bytes: &[u8],
    entry: &CentralEntry,
    cd_offset: usize,
) -> Result<(usize, usize), ArchiveError> {
    let off = usize::try_from(entry.local_offset)
        .map_err(|_| ArchiveError::InvalidFormat("local header offset overflow".into()))?;
    if off + 30 > bytes.len() || off >= cd_offset {
        return Err(ArchiveError::InvalidFormat(format!(
            "local header out of bounds: {}",
            entry.normalized
        )));
    }
    if le32(bytes, off)? != 0x0403_4b50 {
        return Err(ArchiveError::InvalidFormat(format!(
            "bad local header signature: {}",
            entry.normalized
        )));
    }
    let local_flags = le16(bytes, off + 6)?;
    let local_method = le16(bytes, off + 8)?;
    let local_name_len = le16(bytes, off + 26)? as usize;
    let local_extra_len = le16(bytes, off + 28)? as usize;
    let name_start = off + 30;
    let name_end = name_start
        .checked_add(local_name_len)
        .ok_or_else(|| ArchiveError::InvalidFormat("local header overflow".into()))?;
    let extra_end = name_end
        .checked_add(local_extra_len)
        .ok_or_else(|| ArchiveError::InvalidFormat("local header overflow".into()))?;
    if extra_end > bytes.len() || extra_end > cd_offset {
        return Err(ArchiveError::InvalidFormat(format!(
            "local header name/extra out of bounds: {}",
            entry.normalized
        )));
    }
    if local_flags & 0x0001 != 0 || local_flags & 0x0040 != 0 {
        return Err(ArchiveError::UnsafeEntry(format!(
            "encrypted local entry rejected: {}",
            entry.normalized
        )));
    }
    if local_method != entry.method || local_flags != entry.flags {
        return Err(ArchiveError::InvalidFormat(format!(
            "local header does not match central directory: {}",
            entry.normalized
        )));
    }
    if &bytes[name_start..name_end] != entry.name.as_bytes() {
        return Err(ArchiveError::InvalidFormat(format!(
            "local filename does not match central directory: {}",
            entry.normalized
        )));
    }
    reject_zip64_extra(&bytes[name_end..extra_end], "local header")?;
    let data_start = extra_end;
    let comp_len = usize::try_from(entry.compressed_size)
        .map_err(|_| ArchiveError::InvalidFormat("compressed size overflow".into()))?;
    let data_end = data_start
        .checked_add(comp_len)
        .ok_or_else(|| ArchiveError::InvalidFormat("compressed data overflow".into()))?;
    if data_end > bytes.len() || data_end > cd_offset {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry data out of bounds: {}",
            entry.normalized
        )));
    }
    Ok((data_start, data_end))
}

fn stream_entry(
    bytes: &[u8],
    entry: &CentralEntry,
    limits: &ArchiveLimits,
    remaining_total: &mut u64,
    mut writer: Option<&mut dyn Write>,
) -> Result<(u64, String), ArchiveError> {
    if entry.is_dir {
        if let Some(w) = writer.as_deref_mut() {
            let _ = w;
        }
        return Ok((0, String::new()));
    }
    let entry_cap = limits.max_entry_bytes.min(*remaining_total);
    let mut remaining_entry = entry_cap;
    let (data_start, data_end) = data_range(bytes, entry, bytes.len())?;
    let data = &bytes[data_start..data_end];
    let mut hasher = Sha256::new();
    let mut crc = flate2::Crc::new();
    let mut total = 0u64;
    let mut buf = [0u8; 32 * 1024];
    let mut reader: Box<dyn Read + '_> = match entry.method {
        0 => Box::new(Cursor::new(data)),
        8 => Box::new(DeflateDecoder::new(Cursor::new(data))),
        _ => {
            return Err(ArchiveError::UnsafeEntry(format!(
                "unsupported compression method on {}",
                entry.normalized
            )));
        }
    };
    let max_for_take = entry_cap.saturating_add(1);
    let mut limited = reader.by_ref().take(max_for_take);
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| ArchiveError::InvalidFormat(format!("deflate error: {e}")))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| ArchiveError::CapExceeded("expanded size overflow".into()))?;
        if total > entry_cap {
            return Err(ArchiveError::ZipBomb(format!(
                "entry {} exceeds per-entry or total expanded cap",
                entry.normalized
            )));
        }
        if entry.compressed_size == 0 {
            return Err(ArchiveError::ZipBomb(format!(
                "entry {} has zero compressed data",
                entry.normalized
            )));
        }
        if total > entry.compressed_size.saturating_mul(limits.max_ratio) {
            return Err(ArchiveError::ZipBomb(format!(
                "entry {} exceeds the {}:1 compression ratio cap",
                entry.normalized, limits.max_ratio
            )));
        }
        hasher.update(&buf[..n]);
        crc.update(&buf[..n]);
        if let Some(w) = writer.as_deref_mut() {
            w.write_all(&buf[..n])
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        remaining_entry = remaining_entry.saturating_sub(n as u64);
        if remaining_entry == 0 {
            let mut extra = [0u8; 1];
            if limited
                .read(&mut extra)
                .map_err(|e| ArchiveError::InvalidFormat(e.to_string()))?
                > 0
            {
                return Err(ArchiveError::ZipBomb(format!(
                    "entry {} exceeds per-entry or total expanded cap",
                    entry.normalized
                )));
            }
            break;
        }
    }
    if total != entry.uncompressed_size {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry {} expanded to {total} bytes but header declared {}",
            entry.normalized, entry.uncompressed_size
        )));
    }
    if crc.sum() != entry.crc32 {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry {} CRC-32 mismatch",
            entry.normalized
        )));
    }
    *remaining_total = remaining_total.saturating_sub(total);
    Ok((total, hex::encode(hasher.finalize())))
}

fn run_zip(
    bytes: &[u8],
    limits: &ArchiveLimits,
    dest: Option<&Path>,
) -> Result<ArchiveReport, ArchiveError> {
    let (entries, cd_offset) = parse_central_directory(bytes, limits)?;
    let declared_total = entries.iter().try_fold(0u64, |acc, e| {
        acc.checked_add(e.uncompressed_size)
            .ok_or_else(|| ArchiveError::CapExceeded("expanded total overflow".into()))
    })?;
    if declared_total > limits.max_expanded_bytes {
        return Err(ArchiveError::CapExceeded(format!(
            "archive declares {declared_total} expanded bytes; cap is {}",
            limits.max_expanded_bytes
        )));
    }
    let mut remaining_total = limits.max_expanded_bytes;
    let mut report_entries = Vec::with_capacity(entries.len());
    let mut total_actual = 0u64;
    if let Some(root) = dest {
        fs::create_dir_all(root).map_err(|e| ArchiveError::Io(e.to_string()))?;
    }
    for entry in &entries {
        let mut file = None;
        if let Some(root) = dest {
            let path = root.join(&entry.normalized);
            if entry.is_dir {
                fs::create_dir_all(&path).map_err(|e| ArchiveError::Io(e.to_string()))?;
            } else {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|e| ArchiveError::Io(e.to_string()))?;
                }
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| ArchiveError::Io(e.to_string()))?;
                file = Some(f);
            }
        }
        let writer = file.as_mut().map(|f| f as &mut dyn Write);
        let (size, sha) = stream_entry(bytes, entry, limits, &mut remaining_total, writer)?;
        if let Some(f) = file.as_mut() {
            f.flush().map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        total_actual = total_actual
            .checked_add(size)
            .ok_or_else(|| ArchiveError::CapExceeded("expanded total overflow".into()))?;
        report_entries.push(ArchiveEntry {
            path: entry.normalized.clone(),
            size_bytes: size,
            compressed_bytes: entry.compressed_size,
            is_dir: entry.is_dir,
            sha256: sha,
        });
    }
    let _ = cd_offset;
    Ok(ArchiveReport {
        entries: report_entries,
        total_expanded_bytes: total_actual,
        archive_sha256: hex::encode(Sha256::digest(bytes)),
    })
}

/// Fully stream-validate an archive without writing to the filesystem.
pub fn validate_zip(bytes: &[u8]) -> Result<ArchiveReport, ArchiveError> {
    run_zip(bytes, &ArchiveLimits::default(), None)
}

pub fn validate_zip_with_limits(
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<ArchiveReport, ArchiveError> {
    run_zip(bytes, limits, None)
}

/// Stream-extract an archive into an existing fresh directory.
pub fn extract_zip(bytes: &[u8], dest_dir: &Path) -> Result<ArchiveReport, ArchiveError> {
    run_zip(bytes, &ArchiveLimits::default(), Some(dest_dir))
}

pub fn extract_zip_with_limits(
    bytes: &[u8],
    dest_dir: &Path,
    limits: &ArchiveLimits,
) -> Result<ArchiveReport, ArchiveError> {
    run_zip(bytes, limits, Some(dest_dir))
}

/// Read a single bounded entry after validating the archive path.
pub fn read_zip_entry(bytes: &[u8], wanted: &str, max_bytes: u64) -> Result<Vec<u8>, ArchiveError> {
    read_zip_entry_with_limits(bytes, wanted, max_bytes, &ArchiveLimits::default())
}

pub fn read_zip_entry_with_limits(
    bytes: &[u8],
    wanted: &str,
    max_bytes: u64,
    limits: &ArchiveLimits,
) -> Result<Vec<u8>, ArchiveError> {
    let (entries, cd_offset) = parse_central_directory(bytes, limits)?;
    let entry = entries
        .iter()
        .find(|e| e.normalized == wanted)
        .ok_or_else(|| ArchiveError::InvalidFormat(format!("entry not found: {wanted}")))?;
    if entry.is_dir {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry is a directory: {wanted}"
        )));
    }
    if entry.uncompressed_size > max_bytes {
        return Err(ArchiveError::CapExceeded(format!(
            "entry {wanted} exceeds size cap"
        )));
    }
    let (data_start, data_end) = data_range(bytes, entry, cd_offset)?;
    let mut out = Vec::with_capacity(entry.uncompressed_size.min(max_bytes) as usize);
    let mut hasher = Sha256::new();
    let mut crc = flate2::Crc::new();
    let data = &bytes[data_start..data_end];
    let mut reader: Box<dyn Read + '_> = match entry.method {
        0 => Box::new(Cursor::new(data)),
        8 => Box::new(DeflateDecoder::new(Cursor::new(data))),
        _ => {
            return Err(ArchiveError::UnsafeEntry(format!(
                "unsupported compression method on {wanted}"
            )));
        }
    };
    let cap = max_bytes.min(limits.max_entry_bytes).saturating_add(1);
    let mut limited = reader.by_ref().take(cap);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| ArchiveError::InvalidFormat(format!("deflate error: {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes.min(limits.max_entry_bytes) {
            return Err(ArchiveError::CapExceeded(format!(
                "entry {wanted} exceeds size cap"
            )));
        }
        hasher.update(&buf[..n]);
        crc.update(&buf[..n]);
        out.extend_from_slice(&buf[..n]);
    }
    if total != entry.uncompressed_size {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry {wanted} size mismatch"
        )));
    }
    if crc.sum() != entry.crc32 {
        return Err(ArchiveError::InvalidFormat(format!(
            "entry {wanted} CRC-32 mismatch"
        )));
    }
    let _ = hasher;
    Ok(out)
}

/// Staging directory under a canonical jail, removed on drop unless committed.
#[derive(Debug)]
pub struct StagingDir {
    path: PathBuf,
    kept: bool,
}

impl StagingDir {
    pub fn create(parent_root: &Path, request_id: &str) -> Result<Self, ArchiveError> {
        fs::create_dir_all(parent_root).map_err(|e| ArchiveError::Io(e.to_string()))?;
        let canonical =
            fs::canonicalize(parent_root).map_err(|e| ArchiveError::Io(e.to_string()))?;
        let safe_id: String = request_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect();
        let tag = if safe_id.is_empty() {
            "request".to_string()
        } else {
            safe_id
        };
        for attempt in 0u32..64 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(".staging-{tag}-{}-{nanos}-{attempt}", std::process::id());
            let path = canonical.join(name);
            match fs::create_dir(&path) {
                Ok(()) => {
                    return Ok(Self { path, kept: false });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(ArchiveError::Io(e.to_string())),
            }
        }
        Err(ArchiveError::Io(
            "could not allocate staging directory".into(),
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_new(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf, ArchiveError> {
        let parts = crate::files::FileJail::validate_relative(relative)
            .map_err(|_| ArchiveError::UnsafePath("invalid staging path".into()))?;
        let mut path = self.path.clone();
        for (i, part) in parts.iter().enumerate() {
            path.push(part);
            if i + 1 == parts.len() {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|e| ArchiveError::Io(e.to_string()))?;
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| ArchiveError::Io(e.to_string()))?;
                f.write_all(bytes)
                    .map_err(|e| ArchiveError::Io(e.to_string()))?;
                f.flush().map_err(|e| ArchiveError::Io(e.to_string()))?;
            } else {
                fs::create_dir_all(&path).map_err(|e| ArchiveError::Io(e.to_string()))?;
            }
        }
        Ok(path)
    }

    /// Atomically swap this staging directory into `final_path` on the same jail.
    pub fn commit_dir_swap(mut self, final_path: &Path) -> Result<(), ArchiveError> {
        let parent = final_path
            .parent()
            .ok_or_else(|| ArchiveError::Io("final path has no parent".into()))?;
        fs::create_dir_all(parent).map_err(|e| ArchiveError::Io(e.to_string()))?;
        let backup = parent.join(format!(
            ".old-{}-{}",
            final_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dir"),
            std::process::id()
        ));
        if backup.exists() {
            fs::remove_dir_all(&backup).map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        let had_old = final_path.exists();
        if had_old {
            fs::rename(final_path, &backup).map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        if let Err(e) = fs::rename(&self.path, final_path) {
            if had_old {
                let _ = fs::rename(&backup, final_path);
            }
            return Err(ArchiveError::Io(e.to_string()));
        }
        self.kept = true;
        if had_old {
            let _ = fs::remove_dir_all(&backup);
        }
        Ok(())
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub fn archive_file_sha256(path: &Path) -> Result<String, ArchiveError> {
    let bytes = fs::read(path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn ensure_new_file(path: &Path, bytes: &[u8]) -> Result<(), ArchiveError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| ArchiveError::Io(e.to_string()))?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    f.flush().map_err(|e| ArchiveError::Io(e.to_string()))
}
