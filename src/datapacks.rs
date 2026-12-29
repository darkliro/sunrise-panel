//! Per-world datapacks manager: safe ZIP validation, strict `pack.mcmeta`, staged persistence and rollback.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::{self, ArchiveError, ArchiveLimits, StagingDir};
use crate::store::{make_uuidv7, now_ms, sha256_hex};
use crate::wire::ErrorCode;

pub const MAX_COMPRESSED_BYTES: u64 = archive::MAX_COMPRESSED_BYTES;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_EXPANDED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_RATIO: u64 = 100;
pub const MAX_PATH_BYTES: usize = archive::MAX_PATH_BYTES;
pub const MAX_MCMETA_BYTES: u64 = 64 * 1024;
pub const MIN_PACK_FORMAT: i64 = 1;
pub const MAX_PACK_FORMAT: i64 = 128;
pub const MAX_JSON_DEPTH: usize = 24;
pub const MAX_DESCRIPTION_CHARS: usize = 512;

pub fn datapack_limits() -> ArchiveLimits {
    ArchiveLimits {
        max_compressed_bytes: MAX_COMPRESSED_BYTES,
        max_expanded_bytes: MAX_EXPANDED_BYTES,
        max_entries: MAX_ENTRIES,
        max_entry_bytes: MAX_ENTRY_BYTES,
        max_ratio: MAX_RATIO,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatapacksError {
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
}

impl DatapacksError {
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

impl From<ArchiveError> for DatapacksError {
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

pub fn canonical_world_id(raw: &str) -> Result<String, DatapacksError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(DatapacksError::invalid("invalid world_id length"));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(DatapacksError::invalid(
            "world_id contains traversal or control characters",
        ));
    }
    if trimmed.starts_with('.') || trimmed.contains("..") || trimmed.ends_with('.') {
        return Err(DatapacksError::invalid("world_id contains traversal"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(DatapacksError::invalid(
            "world_id contains invalid characters",
        ));
    }
    Ok(lower)
}

pub fn canonical_pack_id_from_filename(filename: &str) -> Result<(String, String), DatapacksError> {
    let trimmed = filename.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DatapacksError::invalid("invalid datapack filename"));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(DatapacksError::invalid(
            "invalid datapack filename characters",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".zip") else {
        return Err(DatapacksError::invalid(
            "datapack filename must end with .zip",
        ));
    };
    let pack_id = canonical_pack_id(stem)?;
    Ok((pack_id.clone(), format!("{pack_id}.zip")))
}

pub fn canonical_pack_id(raw: &str) -> Result<String, DatapacksError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(DatapacksError::invalid("invalid datapack pack_id length"));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(DatapacksError::invalid(
            "pack_id contains traversal or control characters",
        ));
    }
    if trimmed.starts_with('.') || trimmed.contains("..") || trimmed.ends_with('.') {
        return Err(DatapacksError::invalid("pack_id contains traversal"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(DatapacksError::invalid(
            "pack_id contains invalid characters",
        ));
    }
    Ok(lower)
}

pub fn decode_upload_b64(input: &str) -> Result<Vec<u8>, DatapacksError> {
    if input.len() as u64 > MAX_COMPRESSED_BYTES / 3 * 4 + 16 {
        return Err(DatapacksError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    let bytes = crate::mods::decode_base64(input).map_err(|e| DatapacksError {
        status: e.status,
        code: e.code,
        message: e.message,
    })?;
    if bytes.len() as u64 > MAX_COMPRESSED_BYTES {
        return Err(DatapacksError::too_large(
            "upload exceeds the 64 MiB compressed cap",
        ));
    }
    Ok(bytes)
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ─── Strict pack.mcmeta JSON parser ─────────────────────────────────────────

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool,
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn bytes(&self) -> &[u8] {
        self.src.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Result<JsonVal, DatapacksError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(DatapacksError::invalid(
                "pack.mcmeta contains trailing data after JSON value",
            ));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, DatapacksError> {
        if depth > MAX_JSON_DEPTH {
            return Err(DatapacksError::invalid(
                "pack.mcmeta JSON exceeds bounded depth",
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(DatapacksError::invalid("pack.mcmeta JSON is truncated"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b't' => self.parse_literal("true", JsonVal::Bool),
            b'f' => self.parse_literal("false", JsonVal::Bool),
            b'n' => self.parse_literal("null", JsonVal::Null),
            b'-' | b'0'..=b'9' => Ok(JsonVal::Num(self.parse_number()?)),
            _ => Err(DatapacksError::invalid(
                "pack.mcmeta JSON has an invalid token",
            )),
        }
    }

    fn parse_literal(&mut self, lit: &str, value: JsonVal) -> Result<JsonVal, DatapacksError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(DatapacksError::invalid(
                "pack.mcmeta JSON has an invalid literal",
            ))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, DatapacksError> {
        if depth > MAX_JSON_DEPTH {
            return Err(DatapacksError::invalid(
                "pack.mcmeta JSON exceeds bounded depth",
            ));
        }
        self.pos += 1;
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON object key must be a string",
                ));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(DatapacksError::invalid(format!(
                    "pack.mcmeta JSON contains duplicate key: {key}"
                )));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON object is missing ':'",
                ));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(DatapacksError::invalid(
                        "pack.mcmeta JSON object is malformed",
                    ));
                }
            }
        }
        Ok(JsonVal::Obj(entries))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, DatapacksError> {
        if depth > MAX_JSON_DEPTH {
            return Err(DatapacksError::invalid(
                "pack.mcmeta JSON exceeds bounded depth",
            ));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(DatapacksError::invalid(
                        "pack.mcmeta JSON array is malformed",
                    ));
                }
            }
        }
        Ok(JsonVal::Arr(items))
    }

    fn parse_number(&mut self) -> Result<String, DatapacksError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(DatapacksError::invalid(
                        "pack.mcmeta JSON number has leading zero",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON number is malformed",
                ));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON number is malformed",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON number is malformed",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, DatapacksError> {
        if self.peek() != Some(b'"') {
            return Err(DatapacksError::invalid(
                "pack.mcmeta JSON string is not delimited",
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON string is unterminated",
                ));
            };
            if b == b'"' {
                self.pos += 1;
                break;
            }
            if b < 0x20 {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta JSON string contains a raw control character",
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(DatapacksError::invalid(
                        "pack.mcmeta JSON escape is truncated",
                    ));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&unit) {
                            if self.peek() != Some(b'\\') {
                                return Err(DatapacksError::invalid(
                                    "pack.mcmeta JSON has an unpaired surrogate",
                                ));
                            }
                            self.pos += 1;
                            if self.peek() != Some(b'u') {
                                return Err(DatapacksError::invalid(
                                    "pack.mcmeta JSON has an unpaired surrogate",
                                ));
                            }
                            self.pos += 1;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(DatapacksError::invalid(
                                    "pack.mcmeta JSON has an unpaired surrogate",
                                ));
                            }
                            let cp = 0x10000
                                + (((unit as u32) - 0xD800) << 10)
                                + ((low as u32) - 0xDC00);
                            char::from_u32(cp).ok_or_else(|| {
                                DatapacksError::invalid(
                                    "pack.mcmeta JSON has an invalid code point",
                                )
                            })?
                        } else {
                            char::from_u32(unit as u32).ok_or_else(|| {
                                DatapacksError::invalid(
                                    "pack.mcmeta JSON has an invalid code point",
                                )
                            })?
                        };
                        if ch == '\0' {
                            return Err(DatapacksError::invalid(
                                "pack.mcmeta JSON string contains NUL",
                            ));
                        }
                        out.push(ch);
                    }
                    _ => {
                        return Err(DatapacksError::invalid(
                            "pack.mcmeta JSON has an invalid escape sequence",
                        ));
                    }
                }
                continue;
            }
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| DatapacksError::invalid("pack.mcmeta JSON string is invalid"))?;
            self.pos += ch.len_utf8();
            out.push(ch);
        }
        Ok(out)
    }

    fn parse_hex4(&mut self) -> Result<u16, DatapacksError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| DatapacksError::invalid("pack.mcmeta JSON \\u escape is truncated"))?;
        let value = u16::from_str_radix(slice, 16)
            .map_err(|_| DatapacksError::invalid("pack.mcmeta JSON \\u escape is invalid"))?;
        self.pos += 4;
        Ok(value)
    }
}

fn obj_get<'a>(entries: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn plain_description_text(value: &JsonVal, budget: &mut usize, out: &mut String) {
    match value {
        JsonVal::Str(s) => {
            for ch in s.chars() {
                if *budget == 0 {
                    break;
                }
                out.push(ch);
                *budget -= 1;
            }
        }
        JsonVal::Arr(items) => {
            for item in items {
                plain_description_text(item, budget, out);
            }
        }
        JsonVal::Obj(entries) => {
            if let Some(JsonVal::Str(text)) = obj_get(entries, "text") {
                for ch in text.chars() {
                    if *budget == 0 {
                        break;
                    }
                    out.push(ch);
                    *budget -= 1;
                }
            }
            if let Some(extra) = obj_get(entries, "extra") {
                plain_description_text(extra, budget, out);
            }
        }
        _ => {}
    }
}

pub struct ParsedMcmeta {
    pub pack_format: i64,
    pub description: String,
}

pub fn parse_pack_mcmeta(raw: &[u8]) -> Result<ParsedMcmeta, DatapacksError> {
    if raw.len() as u64 > MAX_MCMETA_BYTES {
        return Err(DatapacksError::new(
            413,
            ErrorCode::PayloadTooLarge,
            "pack.mcmeta exceeds the 64 KiB cap",
        ));
    }
    if raw.contains(&0) {
        return Err(DatapacksError::invalid("pack.mcmeta contains NUL bytes"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| DatapacksError::invalid("pack.mcmeta is not valid UTF-8"))?;
    let mut parser = JsonParser::new(text);
    let root = parser.parse_document()?;
    let JsonVal::Obj(root_entries) = root else {
        return Err(DatapacksError::invalid(
            "pack.mcmeta root must be a JSON object",
        ));
    };
    let Some(JsonVal::Obj(pack_entries)) = obj_get(&root_entries, "pack") else {
        return Err(DatapacksError::invalid(
            "pack.mcmeta requires a pack object",
        ));
    };
    let Some(JsonVal::Num(format_raw)) = obj_get(pack_entries, "pack_format") else {
        return Err(DatapacksError::invalid(
            "pack.mcmeta pack.pack_format must be an integer",
        ));
    };
    if format_raw.contains('.')
        || format_raw.contains('e')
        || format_raw.contains('E')
        || !format_raw
            .strip_prefix('-')
            .unwrap_or(format_raw)
            .bytes()
            .all(|b| b.is_ascii_digit())
    {
        return Err(DatapacksError::invalid(
            "pack.mcmeta pack.pack_format must be an integer",
        ));
    }
    let pack_format: i64 = format_raw
        .parse()
        .map_err(|_| DatapacksError::invalid("pack.mcmeta pack_format is out of range"))?;
    if !(MIN_PACK_FORMAT..=MAX_PACK_FORMAT).contains(&pack_format) {
        return Err(DatapacksError::invalid(format!(
            "pack.mcmeta pack_format {pack_format} is outside {MIN_PACK_FORMAT}..={MAX_PACK_FORMAT}"
        )));
    }
    let mut description = String::new();
    if let Some(desc) = obj_get(pack_entries, "description") {
        let mut budget = MAX_DESCRIPTION_CHARS;
        match desc {
            JsonVal::Str(_) | JsonVal::Arr(_) | JsonVal::Obj(_) => {
                plain_description_text(desc, &mut budget, &mut description);
            }
            _ => {
                return Err(DatapacksError::invalid(
                    "pack.mcmeta pack.description must be text or a chat component",
                ));
            }
        }
    }
    let description = crate::wire::clean_text(&description, MAX_DESCRIPTION_CHARS);
    Ok(ParsedMcmeta {
        pack_format,
        description,
    })
}

#[derive(Debug, Clone)]
pub struct ValidatedDatapack {
    pub pack_id: String,
    pub filename: String,
    pub pack_format: i64,
    pub description: String,
    pub archive_sha256: String,
    pub size_bytes: u64,
    pub entry_count: usize,
    pub data_paths: Vec<String>,
}

impl ValidatedDatapack {
    pub fn record(
        &self,
        enabled: bool,
        now: u64,
        existing: Option<&DatapackRecord>,
    ) -> DatapackRecord {
        DatapackRecord {
            pack_id: self.pack_id.clone(),
            filename: if enabled {
                format!("{}.zip", self.pack_id)
            } else {
                format!("{}.zip.disabled", self.pack_id)
            },
            enabled,
            sha256: self.archive_sha256.clone(),
            pack_format: self.pack_format,
            description: self.description.clone(),
            size_bytes: self.size_bytes,
            entry_count: self.entry_count,
            data_paths: self.data_paths.clone(),
            installed_at_ms: existing.map(|e| e.installed_at_ms).unwrap_or(now),
            updated_at_ms: now,
        }
    }
}

pub fn validate_datapack_archive(
    filename: &str,
    bytes: &[u8],
) -> Result<ValidatedDatapack, DatapacksError> {
    validate_datapack_archive_with_limits(filename, bytes, datapack_limits())
}

pub fn validate_datapack_archive_with_limits(
    filename: &str,
    bytes: &[u8],
    limits: ArchiveLimits,
) -> Result<ValidatedDatapack, DatapacksError> {
    if bytes.len() as u64 > limits.max_compressed_bytes {
        return Err(DatapacksError::too_large(
            "datapack exceeds the 64 MiB compressed cap",
        ));
    }
    let (pack_id, _) = canonical_pack_id_from_filename(filename)?;
    let report = archive::validate_zip_with_limits(bytes, &limits)?;
    let meta_raw =
        archive::read_zip_entry_with_limits(bytes, "pack.mcmeta", MAX_MCMETA_BYTES, &limits)?;
    let meta = parse_pack_mcmeta(&meta_raw)?;
    let data_paths: Vec<String> = report
        .entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.path.clone())
        .collect();
    Ok(ValidatedDatapack {
        pack_id: pack_id.clone(),
        filename: format!("{pack_id}.zip"),
        pack_format: meta.pack_format,
        description: meta.description,
        archive_sha256: report.archive_sha256,
        size_bytes: bytes.len() as u64,
        entry_count: report.entries.len(),
        data_paths,
    })
}

// ─── Persistent state ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatapackRecord {
    pub pack_id: String,
    pub filename: String,
    pub enabled: bool,
    pub sha256: String,
    pub pack_format: i64,
    pub description: String,
    pub size_bytes: u64,
    pub entry_count: usize,
    #[serde(default)]
    pub data_paths: Vec<String>,
    pub installed_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorldDatapacksState {
    #[serde(default)]
    pub server_id: String,
    #[serde(default)]
    pub world_id: String,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default = "default_revision")]
    pub applied_revision: u64,
    #[serde(default)]
    pub pending_restart: bool,
    #[serde(default)]
    pub order: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub packs: BTreeMap<String, DatapackRecord>,
}

fn default_revision() -> u64 {
    1
}

impl WorldDatapacksState {
    pub fn enabled_ids(&self) -> Vec<String> {
        self.packs
            .values()
            .filter(|p| p.enabled)
            .map(|p| p.pack_id.clone())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatapackSnapshotFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatapackSnapshotRecord {
    pub snapshot_id: String,
    pub server_id: String,
    pub world_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub order: Vec<String>,
    pub packs: BTreeMap<String, DatapackRecord>,
    pub applied_revision: u64,
    pub pending_restart: bool,
    pub files: Vec<DatapackSnapshotFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatapackSnapshotSummary {
    pub snapshot_id: String,
    pub world_id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub pack_count: usize,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatapackWarning {
    pub kind: String,
    pub pack_ids: Vec<String>,
    pub paths: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatapackEntryView {
    pub pack_id: String,
    pub filename: String,
    pub enabled: bool,
    pub pack_format: i64,
    pub description: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub entry_count: usize,
    pub order_index: Option<usize>,
    pub installed_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorldDatapacksView {
    pub server_id: String,
    pub world_id: String,
    pub revision: u64,
    pub applied_revision: u64,
    pub pending_restart: bool,
    pub runtime_running: bool,
    pub hot_reload_supported: bool,
    pub apply_mode: String,
    pub order: Vec<String>,
    pub packs: Vec<DatapackEntryView>,
    pub warnings: Vec<DatapackWarning>,
    pub snapshots: Vec<DatapackSnapshotSummary>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DatapackRuntime {
    pub running: bool,
    pub hot_reload_supported: bool,
}

#[derive(Debug, Clone)]
pub enum DatapacksPlan {
    Install {
        server_id: String,
        world_id: String,
        validated: ValidatedDatapack,
        archive_bytes: Vec<u8>,
        snapshot_id: String,
        request_id: String,
        reason: String,
        new_revision: u64,
    },
    Enable {
        server_id: String,
        world_id: String,
        pack_id: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    Disable {
        server_id: String,
        world_id: String,
        pack_id: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    Reorder {
        server_id: String,
        world_id: String,
        order: Vec<String>,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    Remove {
        server_id: String,
        world_id: String,
        pack_id: String,
        snapshot_id: String,
        reason: String,
        new_revision: u64,
    },
    Rollback {
        server_id: String,
        world_id: String,
        target_snapshot_id: String,
        pre_snapshot_id: String,
        request_id: String,
        reason: String,
        new_revision: u64,
    },
    Reload {
        server_id: String,
        world_id: String,
        reason: String,
        new_revision: u64,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DatapacksOutcome {
    pub snapshot_id: Option<String>,
    pub restored_snapshot_id: Option<String>,
    pub pack_id: Option<String>,
    pub order: Vec<String>,
    pub pending_restart: bool,
    pub revision: u64,
}

#[derive(Debug)]
pub struct DatapacksManager {
    root: PathBuf,
    canonical_root: Option<PathBuf>,
    server_dirs: HashMap<String, PathBuf>,
    runtime: HashMap<String, DatapackRuntime>,
}

impl Default for DatapacksManager {
    fn default() -> Self {
        Self {
            root: PathBuf::from("data/server"),
            canonical_root: None,
            server_dirs: HashMap::new(),
            runtime: HashMap::new(),
        }
    }
}

fn reject_symlink_component(path: &Path, label: &str) -> Result<(), DatapacksError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DatapacksError::conflict(format!(
                    "refusing symlinked {label}"
                )));
            }
            if !meta.is_dir() {
                return Err(DatapacksError::conflict(format!(
                    "{label} is not a directory"
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DatapacksError::internal(e.to_string())),
    }
}

fn reject_symlink_file(path: &Path) -> Result<(), DatapacksError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(DatapacksError::conflict("refusing symlinked datapack file"))
        }
        Ok(meta) if !meta.is_file() => Err(DatapacksError::conflict(
            "datapack path is not a regular file",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DatapacksError::internal(e.to_string())),
    }
}

fn validate_snapshot_id(id: &str) -> Result<(), DatapacksError> {
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || id.contains("..")
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DatapacksError::invalid("invalid snapshot_id"));
    }
    Ok(())
}

fn validate_snapshot_filename(name: &str) -> Result<(), DatapacksError> {
    if name.is_empty()
        || name.len() > 160
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
        || name.starts_with('.')
    {
        return Err(DatapacksError::conflict("snapshot file path is invalid"));
    }
    Ok(())
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, DatapacksError> {
    fs::create_dir_all(dir).map_err(|e| DatapacksError::internal(e.to_string()))?;
    let tmp_name = format!(
        ".tmp-{}-{}-{}",
        name.replace('/', "_"),
        std::process::id(),
        now_ms()
    );
    let tmp = dir.join(&tmp_name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| DatapacksError::internal(e.to_string()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(DatapacksError::internal(e.to_string()));
    }
    let final_path = dir.join(name);
    if let Err(e) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(DatapacksError::internal(e.to_string()));
    }
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    Ok(final_path)
}

impl DatapacksManager {
    pub fn configure(&mut self, root: &Path) {
        self.root = root.to_path_buf();
        let _ = fs::create_dir_all(root);
        self.canonical_root = Some(fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
    }

    pub fn configure_server_dirs(&mut self, server_dirs: HashMap<String, PathBuf>) {
        self.server_dirs = server_dirs;
    }

    pub fn root(&self) -> PathBuf {
        self.canonical_root
            .clone()
            .unwrap_or_else(|| self.root.clone())
    }

    fn server_worlds_root(&self, server_id: &str) -> PathBuf {
        if let Some(dir) = self.server_dirs.get(server_id) {
            return dir.clone();
        }
        self.root().join("worlds").join(server_id)
    }

    pub fn manifest_revisions(&self) -> Vec<((String, String), u64)> {
        let mut out = Vec::new();
        let mut servers: Vec<(String, PathBuf)> = self
            .server_dirs
            .iter()
            .map(|(id, dir)| (id.clone(), dir.clone()))
            .collect();
        let root = self.root().join("worlds");
        if let Ok(entries) = fs::read_dir(&root) {
            for server_entry in entries.flatten() {
                let Ok(server_ty) = server_entry.file_type() else {
                    continue;
                };
                if !server_ty.is_dir() || server_ty.is_symlink() {
                    continue;
                }
                let Some(server_id) = server_entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if self.server_dirs.contains_key(&server_id) {
                    continue;
                }
                servers.push((server_id, server_entry.path()));
            }
        }
        for (server_id, server_root) in servers {
            let Ok(worlds) = fs::read_dir(&server_root) else {
                continue;
            };
            for world_entry in worlds.flatten() {
                let Ok(world_ty) = world_entry.file_type() else {
                    continue;
                };
                if !world_ty.is_dir() || world_ty.is_symlink() {
                    continue;
                }
                let Some(world_id) = world_entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let manifest = world_entry
                    .path()
                    .join("datapacks")
                    .join("datapack_order.json");
                if let Ok(raw) = fs::read_to_string(&manifest)
                    && let Ok(state) = serde_json::from_str::<WorldDatapacksState>(&raw)
                {
                    out.push(((server_id.clone(), world_id), state.revision.max(1)));
                }
            }
        }
        out
    }

    pub fn set_runtime(&mut self, server_id: &str, running: bool, hot_reload_supported: bool) {
        self.runtime.insert(
            server_id.to_string(),
            DatapackRuntime {
                running,
                hot_reload_supported,
            },
        );
    }

    pub fn runtime(&self, server_id: &str) -> DatapackRuntime {
        self.runtime.get(server_id).copied().unwrap_or_default()
    }

    pub fn worlds_for(&self, server_id: &str) -> Vec<String> {
        let root = self.server_worlds_root(server_id);
        let mut worlds = Vec::new();
        if let Ok(meta) = fs::symlink_metadata(&root)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
            && let Ok(entries) = fs::read_dir(&root)
        {
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_dir() {
                    continue;
                }
                let Ok(ty) = entry.file_type() else {
                    continue;
                };
                if ty.is_symlink() {
                    continue;
                }
                if let Some(name) = entry.file_name().to_str()
                    && let Ok(canon) = canonical_world_id(name)
                {
                    worlds.push(canon);
                }
            }
        }
        worlds.sort();
        worlds
    }

    fn world_paths(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<(String, String, PathBuf, PathBuf), DatapacksError> {
        if server_id.is_empty()
            || server_id.len() > 64
            || !server_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(DatapacksError::invalid("invalid server_id"));
        }
        let world = canonical_world_id(world_id)?;
        let (world_dir, datapacks_dir) = if let Some(server_root) = self.server_dirs.get(server_id)
        {
            let world_dir = server_root.join(&world);
            let datapacks_dir = world_dir.join("datapacks");
            reject_symlink_component(server_root, "server directory")?;
            reject_symlink_component(&world_dir, "world directory")?;
            reject_symlink_component(&datapacks_dir, "world datapacks directory")?;
            (world_dir, datapacks_dir)
        } else {
            let root = self.root();
            let worlds_dir = root.join("worlds");
            let server_dir = worlds_dir.join(server_id);
            let world_dir = server_dir.join(&world);
            let datapacks_dir = world_dir.join("datapacks");
            reject_symlink_component(&worlds_dir, "worlds root")?;
            reject_symlink_component(&server_dir, "server worlds directory")?;
            reject_symlink_component(&world_dir, "world directory")?;
            reject_symlink_component(&datapacks_dir, "world datapacks directory")?;
            (world_dir, datapacks_dir)
        };
        Ok((server_id.to_string(), world, world_dir, datapacks_dir))
    }

    fn snapshots_root(&self, server_id: &str, world_id: &str) -> PathBuf {
        self.root()
            .join("datapacks")
            .join(server_id)
            .join(world_id)
            .join("snapshots")
    }

    pub fn world_state(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<WorldDatapacksState, DatapacksError> {
        let (server, world, _world_dir, datapacks_dir) = self.world_paths(server_id, world_id)?;
        let manifest_path = datapacks_dir.join("datapack_order.json");
        match fs::symlink_metadata(&manifest_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(DatapacksError::conflict(
                    "refusing symlinked datapack manifest",
                ));
            }
            _ => {}
        }
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            let state: WorldDatapacksState = serde_json::from_str(&raw)
                .map_err(|_| DatapacksError::conflict("datapack_order.json is corrupt"))?;
            if !state.server_id.is_empty() && state.server_id != server {
                return Err(DatapacksError::conflict(
                    "datapack_order.json belongs to another server",
                ));
            }
            if !state.world_id.is_empty() && state.world_id != world {
                return Err(DatapacksError::conflict(
                    "datapack_order.json belongs to another world",
                ));
            }
            let mut state = state;
            state.server_id = server;
            state.world_id = world;
            state.revision = state.revision.max(1);
            state.applied_revision = state.applied_revision.max(1);
            return Ok(state);
        }
        Ok(WorldDatapacksState {
            server_id: server,
            world_id: world,
            revision: 1,
            applied_revision: 1,
            pending_restart: false,
            order: Vec::new(),
            files: Vec::new(),
            packs: BTreeMap::new(),
        })
    }

    fn persist_state(
        &self,
        datapacks_dir: &Path,
        state: &WorldDatapacksState,
    ) -> Result<(), DatapacksError> {
        let mut manifest = state.clone();
        manifest.files = manifest
            .order
            .iter()
            .filter_map(|id| manifest.packs.get(id))
            .map(|p| p.filename.clone())
            .collect();
        let raw = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| DatapacksError::internal(e.to_string()))?;
        atomic_write(datapacks_dir, "datapack_order.json", &raw)?;
        Ok(())
    }

    fn snapshots_for(&self, server_id: &str, world_id: &str) -> Vec<DatapackSnapshotSummary> {
        let root = self.snapshots_root(server_id, world_id);
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&root) else {
            return out;
        };
        for entry in entries.flatten() {
            let manifest = entry.path().join("manifest.json");
            let Ok(raw) = fs::read_to_string(&manifest) else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<DatapackSnapshotRecord>(&raw) else {
                continue;
            };
            if record.server_id != server_id || record.world_id != world_id {
                continue;
            }
            out.push(DatapackSnapshotSummary {
                snapshot_id: record.snapshot_id.clone(),
                world_id: record.world_id.clone(),
                created_at_ms: record.created_at_ms,
                reason: record.reason.clone(),
                pack_count: record.packs.len(),
                file_count: record.files.len(),
            });
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.created_at_ms));
        out
    }

    fn warnings_for(state: &WorldDatapacksState) -> Vec<DatapackWarning> {
        let mut warnings = Vec::new();
        let mut path_owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let enabled: Vec<&DatapackRecord> = state
            .order
            .iter()
            .filter_map(|id| state.packs.get(id))
            .filter(|p| p.enabled)
            .collect();
        for pack in &enabled {
            for path in &pack.data_paths {
                if path.starts_with("data/") {
                    path_owners
                        .entry(path.clone())
                        .or_default()
                        .push(pack.pack_id.clone());
                }
            }
        }
        for (path, owners) in path_owners {
            if owners.len() > 1 {
                let mut dedup = owners.clone();
                dedup.sort();
                dedup.dedup();
                if dedup.len() > 1 {
                    warnings.push(DatapackWarning {
                        kind: "conflict".into(),
                        pack_ids: dedup.clone(),
                        paths: vec![path.clone()],
                        message: format!("conflict on {path} between {}", dedup.join(", ")),
                    });
                }
            }
        }
        let categories = ["worldgen", "dimension", "biome", "structure"];
        for pack in &enabled {
            let mut seen_paths = HashSet::new();
            for path in &pack.data_paths {
                let segments: Vec<&str> = path.split('/').collect();
                let Some(category) = categories
                    .iter()
                    .find(|cat| segments.iter().any(|seg| seg == *cat))
                else {
                    continue;
                };
                if !seen_paths.insert((path.clone(), *category)) {
                    continue;
                }
                warnings.push(DatapackWarning {
                    kind: "worldgen".into(),
                    pack_ids: vec![pack.pack_id.clone()],
                    paths: vec![path.clone()],
                    message: format!("worldgen ({category}) content in {}: {path}", pack.pack_id),
                });
                if warnings.len() >= 400 {
                    break;
                }
            }
            if warnings.len() >= 400 {
                break;
            }
        }
        warnings.truncate(400);
        warnings
    }

    pub fn view(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<WorldDatapacksView, DatapacksError> {
        let state = self.world_state(server_id, world_id)?;
        let runtime = self.runtime(server_id);
        let mut packs: Vec<DatapackEntryView> = state
            .packs
            .values()
            .map(|p| DatapackEntryView {
                pack_id: p.pack_id.clone(),
                filename: p.filename.clone(),
                enabled: p.enabled,
                pack_format: p.pack_format,
                description: p.description.clone(),
                sha256: p.sha256.clone(),
                size_bytes: p.size_bytes,
                entry_count: p.entry_count,
                order_index: if p.enabled {
                    state.order.iter().position(|id| id == &p.pack_id)
                } else {
                    None
                },
                installed_at_ms: p.installed_at_ms,
                updated_at_ms: p.updated_at_ms,
            })
            .collect();
        packs.sort_by(|a, b| {
            let ai = a.order_index.unwrap_or(usize::MAX);
            let bi = b.order_index.unwrap_or(usize::MAX);
            ai.cmp(&bi).then(a.pack_id.cmp(&b.pack_id))
        });
        let warnings = Self::warnings_for(&state);
        let apply_mode = if state.pending_restart {
            "restart"
        } else if runtime.hot_reload_supported {
            "reload"
        } else {
            "restart"
        };
        Ok(WorldDatapacksView {
            server_id: state.server_id,
            world_id: state.world_id,
            revision: state.revision,
            applied_revision: state.applied_revision,
            pending_restart: state.pending_restart,
            runtime_running: runtime.running,
            hot_reload_supported: runtime.hot_reload_supported,
            apply_mode: apply_mode.to_string(),
            order: state.order,
            packs,
            warnings,
            snapshots: self.snapshots_for(server_id, world_id),
        })
    }

    pub fn state_for_plan_preview(
        &self,
        server_id: &str,
        world_id: &str,
    ) -> Result<WorldDatapacksState, DatapacksError> {
        self.world_state(server_id, world_id)
    }

    fn create_snapshot(
        &self,
        server_id: &str,
        world_id: &str,
        state: &WorldDatapacksState,
        snapshot_id: &str,
        reason: &str,
        now: u64,
    ) -> Result<DatapackSnapshotRecord, DatapacksError> {
        validate_snapshot_id(snapshot_id)?;
        let (_world_dir, datapacks_dir) = {
            let (_, _, wd, dd) = self.world_paths(server_id, world_id)?;
            (wd, dd)
        };
        let snap_dir = self.snapshots_root(server_id, world_id).join(snapshot_id);
        let files_dir = snap_dir.join("files");
        fs::create_dir_all(&files_dir).map_err(|e| DatapacksError::internal(e.to_string()))?;
        let mut files = Vec::new();
        for pack in state.packs.values() {
            let src = datapacks_dir.join(&pack.filename);
            reject_symlink_file(&src)?;
            let Ok(bytes) = fs::read(&src) else {
                continue;
            };
            let dest = files_dir.join(&pack.filename);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(|e| DatapacksError::internal(e.to_string()))?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| DatapacksError::internal(e.to_string()))?;
            files.push(DatapackSnapshotFile {
                path: pack.filename.clone(),
                size_bytes: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
            });
        }
        let record = DatapackSnapshotRecord {
            snapshot_id: snapshot_id.to_string(),
            server_id: server_id.to_string(),
            world_id: world_id.to_string(),
            created_at_ms: now,
            reason: reason.to_string(),
            order: state.order.clone(),
            packs: state.packs.clone(),
            applied_revision: state.applied_revision,
            pending_restart: state.pending_restart,
            files,
        };
        let raw = serde_json::to_vec_pretty(&record)
            .map_err(|e| DatapacksError::internal(e.to_string()))?;
        let manifest = snap_dir.join("manifest.json");
        if fs::symlink_metadata(&manifest)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(DatapacksError::conflict(
                "refusing symlinked snapshot manifest",
            ));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&manifest)
            .map_err(|e| DatapacksError::internal(e.to_string()))?;
        f.write_all(&raw)
            .and_then(|_| f.sync_all())
            .map_err(|e| DatapacksError::internal(e.to_string()))?;
        Ok(record)
    }

    pub fn verify_snapshot(
        &self,
        server_id: &str,
        world_id: &str,
        snapshot_id: &str,
    ) -> Result<DatapackSnapshotRecord, DatapacksError> {
        validate_snapshot_id(snapshot_id)?;
        let (_, world, _, _) = self.world_paths(server_id, world_id)?;
        let snap_dir = self.snapshots_root(server_id, &world).join(snapshot_id);
        let manifest = snap_dir.join("manifest.json");
        let raw = fs::read_to_string(&manifest)
            .map_err(|_| DatapacksError::not_found("datapack snapshot not found"))?;
        let record: DatapackSnapshotRecord = serde_json::from_str(&raw)
            .map_err(|_| DatapacksError::conflict("datapack snapshot manifest is corrupt"))?;
        if record.server_id != server_id || record.world_id != world {
            return Err(DatapacksError::conflict(
                "datapack snapshot does not belong to this server/world",
            ));
        }
        if record.snapshot_id != snapshot_id {
            return Err(DatapacksError::conflict("snapshot id mismatch"));
        }
        let files_dir = snap_dir.join("files");
        for file in &record.files {
            validate_snapshot_filename(&file.path)?;
            let path = files_dir.join(&file.path);
            reject_symlink_file(&path)?;
            let bytes = fs::read(&path)
                .map_err(|_| DatapacksError::conflict("snapshot file is missing"))?;
            if bytes.len() as u64 != file.size_bytes || sha256_hex(&bytes) != file.sha256 {
                return Err(DatapacksError::conflict(
                    "rollback snapshot bytes failed SHA-256 verification",
                ));
            }
        }
        for pack in record.packs.values() {
            validate_snapshot_filename(&pack.filename)?;
            let present = record.files.iter().any(|f| f.path == pack.filename);
            if !present {
                return Err(DatapacksError::conflict(
                    "snapshot manifest references a missing pack file",
                ));
            }
        }
        Ok(record)
    }

    fn pending_after(&self, server_id: &str, state: &WorldDatapacksState) -> bool {
        let runtime = self.runtime(server_id);
        state.pending_restart || runtime.running || !runtime.hot_reload_supported
    }

    fn ensure_write_dirs(
        &self,
        world_id: &str,
        server_id: &str,
    ) -> Result<(PathBuf, PathBuf), DatapacksError> {
        let (_, _, world_dir, datapacks_dir) = self.world_paths(server_id, world_id)?;
        fs::create_dir_all(&world_dir).map_err(|e| DatapacksError::internal(e.to_string()))?;
        reject_symlink_component(&world_dir, "world directory")?;
        fs::create_dir_all(&datapacks_dir).map_err(|e| DatapacksError::internal(e.to_string()))?;
        reject_symlink_component(&datapacks_dir, "world datapacks directory")?;
        Ok((world_dir, datapacks_dir))
    }

    pub fn apply_plan(&mut self, plan: &DatapacksPlan) -> Result<DatapacksOutcome, DatapacksError> {
        let now = now_ms();
        match plan {
            DatapacksPlan::Install {
                server_id,
                world_id,
                validated,
                archive_bytes,
                snapshot_id,
                request_id,
                reason,
                new_revision,
            } => {
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let state = self.world_state(server_id, &world)?;
                self.create_snapshot(server_id, &world, &state, snapshot_id, reason, now)?;
                let (_world_dir, datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                let existing = state.packs.get(&validated.pack_id);
                let enabled = existing.map(|p| p.enabled).unwrap_or(true);
                let record = validated.record(enabled, now, existing);
                reject_symlink_file(&datapacks_dir.join(&record.filename))?;
                atomic_write(&datapacks_dir, &record.filename, archive_bytes)?;
                let other = if enabled {
                    format!("{}.zip.disabled", validated.pack_id)
                } else {
                    format!("{}.zip", validated.pack_id)
                };
                let other_path = datapacks_dir.join(&other);
                if reject_symlink_file(&other_path).is_ok() && other_path.is_file() {
                    let _ = fs::remove_file(&other_path);
                }
                let mut updated = state;
                updated.packs.insert(record.pack_id.clone(), record.clone());
                if enabled {
                    if !updated.order.contains(&record.pack_id) {
                        updated.order.push(record.pack_id.clone());
                    }
                } else {
                    updated.order.retain(|id| id != &record.pack_id);
                }
                updated.revision = *new_revision;
                updated.pending_restart = self.pending_after(server_id, &updated);
                self.persist_state(&datapacks_dir, &updated)?;
                let _ = request_id;
                Ok(DatapacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    pack_id: Some(record.pack_id),
                    order: updated.order,
                    pending_restart: updated.pending_restart,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
            DatapacksPlan::Enable {
                server_id,
                world_id,
                pack_id,
                snapshot_id,
                reason,
                new_revision,
            }
            | DatapacksPlan::Disable {
                server_id,
                world_id,
                pack_id,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let enable = matches!(plan, DatapacksPlan::Enable { .. });
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let state = self.world_state(server_id, &world)?;
                let canonical = canonical_pack_id(pack_id)?;
                let Some(pack) = state.packs.get(&canonical).cloned() else {
                    return Err(DatapacksError::not_found("datapack is not installed"));
                };
                self.create_snapshot(server_id, &world, &state, snapshot_id, reason, now)?;
                let (_, datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                let old_name = pack.filename.clone();
                let new_name = if enable {
                    format!("{canonical}.zip")
                } else {
                    format!("{canonical}.zip.disabled")
                };
                if old_name != new_name {
                    let old_path = datapacks_dir.join(&old_name);
                    let new_path = datapacks_dir.join(&new_name);
                    reject_symlink_file(&old_path)?;
                    reject_symlink_file(&new_path)?;
                    if !old_path.is_file() {
                        return Err(DatapacksError::conflict("datapack file is missing on disk"));
                    }
                    fs::rename(&old_path, &new_path)
                        .map_err(|e| DatapacksError::internal(e.to_string()))?;
                }
                let mut updated = state;
                if let Some(rec) = updated.packs.get_mut(&canonical) {
                    rec.enabled = enable;
                    rec.filename = new_name;
                    rec.updated_at_ms = now;
                }
                if enable {
                    if !updated.order.contains(&canonical) {
                        updated.order.push(canonical.clone());
                    }
                } else {
                    updated.order.retain(|id| id != &canonical);
                }
                updated.revision = *new_revision;
                updated.pending_restart = self.pending_after(server_id, &updated);
                self.persist_state(&datapacks_dir, &updated)?;
                Ok(DatapacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    pack_id: Some(canonical),
                    order: updated.order,
                    pending_restart: updated.pending_restart,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
            DatapacksPlan::Reorder {
                server_id,
                world_id,
                order,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let state = self.world_state(server_id, &world)?;
                let mut updated = state;
                let desired: Vec<String> = order
                    .iter()
                    .map(|id| canonical_pack_id(id))
                    .collect::<Result<Vec<_>, _>>()?;
                if desired.len() != updated.order.len()
                    || desired.iter().collect::<HashSet<_>>() != updated.order.iter().collect()
                {
                    return Err(DatapacksError::invalid(
                        "reorder must list every enabled datapack exactly once",
                    ));
                }
                self.create_snapshot(server_id, &world, &updated, snapshot_id, reason, now)?;
                let (_, datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                updated.order = desired;
                updated.revision = *new_revision;
                updated.pending_restart = self.pending_after(server_id, &updated);
                self.persist_state(&datapacks_dir, &updated)?;
                Ok(DatapacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    order: updated.order,
                    pending_restart: updated.pending_restart,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
            DatapacksPlan::Remove {
                server_id,
                world_id,
                pack_id,
                snapshot_id,
                reason,
                new_revision,
            } => {
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let state = self.world_state(server_id, &world)?;
                let canonical = canonical_pack_id(pack_id)?;
                let Some(pack) = state.packs.get(&canonical).cloned() else {
                    return Err(DatapacksError::not_found("datapack is not installed"));
                };
                self.create_snapshot(server_id, &world, &state, snapshot_id, reason, now)?;
                let (_, datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                let path = datapacks_dir.join(&pack.filename);
                reject_symlink_file(&path)?;
                if path.is_file() {
                    fs::remove_file(&path).map_err(|e| DatapacksError::internal(e.to_string()))?;
                }
                let mut updated = state;
                updated.packs.remove(&canonical);
                updated.order.retain(|id| id != &canonical);
                updated.revision = *new_revision;
                updated.pending_restart = self.pending_after(server_id, &updated);
                self.persist_state(&datapacks_dir, &updated)?;
                Ok(DatapacksOutcome {
                    snapshot_id: Some(snapshot_id.clone()),
                    pack_id: Some(canonical),
                    order: updated.order,
                    pending_restart: updated.pending_restart,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
            DatapacksPlan::Rollback {
                server_id,
                world_id,
                target_snapshot_id,
                pre_snapshot_id,
                request_id,
                reason,
                new_revision,
            } => {
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let target = self.verify_snapshot(server_id, &world, target_snapshot_id)?;
                let current = self.world_state(server_id, &world)?;
                self.create_snapshot(server_id, &world, &current, pre_snapshot_id, reason, now)?;
                let (world_dir, _datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                let staging =
                    StagingDir::create(&world_dir, request_id).map_err(DatapacksError::from)?;
                for file in &target.files {
                    validate_snapshot_filename(&file.path)?;
                    let src = self
                        .snapshots_root(server_id, &world)
                        .join(target_snapshot_id)
                        .join("files")
                        .join(&file.path);
                    reject_symlink_file(&src)?;
                    let bytes = fs::read(&src)
                        .map_err(|_| DatapacksError::conflict("snapshot file is missing"))?;
                    if bytes.len() as u64 != file.size_bytes || sha256_hex(&bytes) != file.sha256 {
                        return Err(DatapacksError::conflict(
                            "rollback snapshot bytes failed SHA-256 verification",
                        ));
                    }
                    let dest = staging.path().join(&file.path);
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&dest)
                        .map_err(|e| DatapacksError::internal(e.to_string()))?;
                    f.write_all(&bytes)
                        .and_then(|_| f.sync_all())
                        .map_err(|e| DatapacksError::internal(e.to_string()))?;
                }
                let mut restored = WorldDatapacksState {
                    server_id: server_id.clone(),
                    world_id: world.clone(),
                    revision: *new_revision,
                    applied_revision: target.applied_revision.max(1),
                    pending_restart: false,
                    order: target.order.clone(),
                    files: Vec::new(),
                    packs: target.packs.clone(),
                };
                restored.pending_restart =
                    target.pending_restart || self.pending_after(server_id, &restored);
                // persisted inside the staging directory so the directory swap is atomic
                {
                    let mut manifest = restored.clone();
                    manifest.files = manifest
                        .order
                        .iter()
                        .filter_map(|id| manifest.packs.get(id))
                        .map(|p| p.filename.clone())
                        .collect();
                    let raw = serde_json::to_vec_pretty(&manifest)
                        .map_err(|e| DatapacksError::internal(e.to_string()))?;
                    atomic_write(staging.path(), "datapack_order.json", &raw)?;
                }
                let final_dir = world_dir.join("datapacks");
                staging
                    .commit_dir_swap(&final_dir)
                    .map_err(DatapacksError::from)?;
                self.persist_state(&final_dir, &restored)?;
                Ok(DatapacksOutcome {
                    snapshot_id: Some(pre_snapshot_id.clone()),
                    restored_snapshot_id: Some(target_snapshot_id.clone()),
                    order: restored.order,
                    pending_restart: restored.pending_restart,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
            DatapacksPlan::Reload {
                server_id,
                world_id,
                reason,
                new_revision,
            } => {
                let runtime = self.runtime(server_id);
                if !runtime.hot_reload_supported {
                    return Err(DatapacksError::conflict(
                        "requires_restart: runtime probe reports hot reload is unsupported",
                    ));
                }
                let (_, world, _, _) = self.world_paths(server_id, world_id)?;
                let mut state = self.world_state(server_id, &world)?;
                let (_, datapacks_dir) = self.ensure_write_dirs(&world, server_id)?;
                state.revision = *new_revision;
                state.applied_revision = *new_revision;
                state.pending_restart = false;
                let _ = reason;
                self.persist_state(&datapacks_dir, &state)?;
                Ok(DatapacksOutcome {
                    order: state.order,
                    pending_restart: false,
                    revision: *new_revision,
                    ..Default::default()
                })
            }
        }
    }
}

pub fn new_snapshot_id(now: u64) -> String {
    format!("dpsnap-{}", make_uuidv7(now))
}
