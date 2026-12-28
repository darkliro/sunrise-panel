//! Sandboxed file browser jailed to a configured data root.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::store::{random_bytes, sha256_hex};

pub const MAX_READ_BYTES: usize = 256 * 1024;
pub const MAX_WRITE_BYTES: usize = 1024 * 1024;
pub const MAX_REL_PATH_BYTES: usize = 512;

pub const ALLOWED_EXTENSIONS: &[&str] = &[
    "toml",
    "json",
    "yml",
    "yaml",
    "properties",
    "conf",
    "cfg",
    "txt",
    "md",
    "log",
    "csv",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    InvalidPath(String),
    SymlinkEscape,
    DisallowedExtension,
    BinaryRejected,
    TooLarge,
    NotFound,
    NotAFile,
    NotADirectory,
    Io(String),
}

impl FileError {
    pub fn status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Io(_) => 500,
            _ => 400,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "invalid_path",
            Self::SymlinkEscape => "symlink_escape",
            Self::DisallowedExtension => "disallowed_extension",
            Self::BinaryRejected => "binary_rejected",
            Self::TooLarge => "payload_too_large",
            Self::NotFound => "not_found",
            Self::NotAFile => "not_a_file",
            Self::NotADirectory => "not_a_directory",
            Self::Io(_) => "io_error",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::InvalidPath(m) => format!("invalid path: {m}"),
            Self::SymlinkEscape => "path escapes the sandbox via a symlink".into(),
            Self::DisallowedExtension => "file extension is not allowlisted".into(),
            Self::BinaryRejected => "binary or NUL-containing content is rejected".into(),
            Self::TooLarge => "file exceeds the configured size cap".into(),
            Self::NotFound => "path not found".into(),
            Self::NotAFile => "path is not a regular file".into(),
            Self::NotADirectory => "path is not a directory".into(),
            Self::Io(e) => format!("filesystem error: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub extension_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileListing {
    pub path: String,
    pub entries: Vec<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRead {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteResult {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub atomic: bool,
}

#[derive(Debug, Clone)]
pub struct FileJail {
    root: PathBuf,
}

impl FileJail {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, FileError> {
        let root = root.as_ref();
        fs::create_dir_all(root).map_err(|e| FileError::Io(e.to_string()))?;
        let root = fs::canonicalize(root).map_err(|e| FileError::Io(e.to_string()))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn validate_relative(rel: &str) -> Result<Vec<String>, FileError> {
        if rel.len() > MAX_REL_PATH_BYTES {
            return Err(FileError::InvalidPath("path too long".into()));
        }
        if rel.contains('\0') {
            return Err(FileError::InvalidPath("NUL byte in path".into()));
        }
        if rel.chars().any(|c| c.is_control()) {
            return Err(FileError::InvalidPath("control character in path".into()));
        }
        if rel.contains('\\') {
            return Err(FileError::InvalidPath("backslash is not allowed".into()));
        }
        if rel.starts_with('/') {
            return Err(FileError::InvalidPath(
                "absolute paths are not allowed".into(),
            ));
        }
        let mut parts = Vec::new();
        let path = Path::new(rel);
        for comp in path.components() {
            match comp {
                Component::Normal(part) => {
                    let s = part
                        .to_str()
                        .ok_or_else(|| FileError::InvalidPath("non-UTF-8 path".into()))?;
                    if s == "." || s == ".." || s.is_empty() {
                        return Err(FileError::InvalidPath(
                            "dot segments are not allowed".into(),
                        ));
                    }
                    parts.push(s.to_string());
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(FileError::InvalidPath(
                        "parent traversal is not allowed".into(),
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(FileError::InvalidPath(
                        "absolute paths are not allowed".into(),
                    ));
                }
            }
        }
        Ok(parts)
    }

    pub fn extension_allowed(path: &str) -> bool {
        let parts = match Self::validate_relative(path) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let Some(name) = parts.last() else {
            return false;
        };
        let Some((_, ext)) = name.rsplit_once('.') else {
            return false;
        };
        ALLOWED_EXTENSIONS
            .iter()
            .any(|a| a.eq_ignore_ascii_case(ext))
    }

    fn resolve(&self, rel: &str) -> Result<(PathBuf, Vec<String>), FileError> {
        let parts = Self::validate_relative(rel)?;
        let mut current = self.root.clone();
        for part in &parts {
            current.push(part);
            match fs::symlink_metadata(&current) {
                Ok(md) => {
                    if md.file_type().is_symlink() {
                        return Err(FileError::SymlinkEscape);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if current.exists() {
                        return Err(FileError::SymlinkEscape);
                    }
                    break;
                }
                Err(e) => return Err(FileError::Io(e.to_string())),
            }
        }
        if current.exists() {
            let canon = fs::canonicalize(&current).map_err(|_| FileError::SymlinkEscape)?;
            if !canon.starts_with(&self.root) {
                return Err(FileError::SymlinkEscape);
            }
        } else if let Some(parent) = current.parent() {
            let canon_parent = fs::canonicalize(parent).map_err(|_| FileError::NotFound)?;
            if !canon_parent.starts_with(&self.root) {
                return Err(FileError::SymlinkEscape);
            }
        }
        Ok((current, parts))
    }

    pub fn list(&self, rel: &str) -> Result<FileListing, FileError> {
        let rel = rel.trim();
        let (dir, _) = self.resolve(rel)?;
        let md = fs::symlink_metadata(&dir).map_err(|_| FileError::NotFound)?;
        if md.file_type().is_symlink() {
            return Err(FileError::SymlinkEscape);
        }
        if !md.is_dir() {
            return Err(FileError::NotADirectory);
        }
        let mut entries = Vec::new();
        let read_dir = fs::read_dir(&dir).map_err(|e| FileError::Io(e.to_string()))?;
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let md = match fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let kind = if md.file_type().is_symlink() {
                "symlink"
            } else if md.is_dir() {
                "dir"
            } else if md.is_file() {
                "file"
            } else {
                "other"
            };
            let child_rel = if rel.is_empty() || rel == "." {
                name.clone()
            } else {
                format!("{}/{}", rel.trim_end_matches('/'), name)
            };
            entries.push(FileEntry {
                name,
                path: child_rel.clone(),
                kind: kind.to_string(),
                size_bytes: if md.is_file() { md.len() } else { 0 },
                extension_allowed: kind == "dir" || Self::extension_allowed(&child_rel),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(FileListing {
            path: if rel.is_empty() {
                ".".into()
            } else {
                rel.to_string()
            },
            entries,
        })
    }

    pub fn read_text(&self, rel: &str) -> Result<FileRead, FileError> {
        let (path, _) = self.resolve(rel)?;
        if !Self::extension_allowed(rel) {
            return Err(FileError::DisallowedExtension);
        }
        let md = fs::symlink_metadata(&path).map_err(|_| FileError::NotFound)?;
        if md.file_type().is_symlink() {
            return Err(FileError::SymlinkEscape);
        }
        if !md.is_file() {
            return Err(FileError::NotAFile);
        }
        if md.len() as usize > MAX_READ_BYTES {
            return Err(FileError::TooLarge);
        }
        let bytes = fs::read(&path).map_err(|e| FileError::Io(e.to_string()))?;
        if bytes.len() > MAX_READ_BYTES {
            return Err(FileError::TooLarge);
        }
        if bytes.contains(&0) {
            return Err(FileError::BinaryRejected);
        }
        let content = String::from_utf8(bytes.clone()).map_err(|_| FileError::BinaryRejected)?;
        Ok(FileRead {
            path: rel.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            content,
        })
    }

    pub fn write_text_atomic(
        &self,
        rel: &str,
        content: &str,
    ) -> Result<FileWriteResult, FileError> {
        let (path, parts) = self.resolve(rel)?;
        if !Self::extension_allowed(rel) {
            return Err(FileError::DisallowedExtension);
        }
        let bytes = content.as_bytes();
        if bytes.len() > MAX_WRITE_BYTES {
            return Err(FileError::TooLarge);
        }
        if content.contains('\0') {
            return Err(FileError::BinaryRejected);
        }
        if parts.is_empty() {
            return Err(FileError::InvalidPath("a file path is required".into()));
        }
        let parent = path
            .parent()
            .ok_or_else(|| FileError::InvalidPath("missing parent".into()))?;
        let parent_canon = fs::canonicalize(parent).map_err(|_| FileError::NotFound)?;
        if !parent_canon.starts_with(&self.root) {
            return Err(FileError::SymlinkEscape);
        }
        if let Ok(md) = fs::symlink_metadata(&path) {
            if md.file_type().is_symlink() {
                return Err(FileError::SymlinkEscape);
            }
            if !md.is_file() {
                return Err(FileError::NotAFile);
            }
        }
        let suffix = hex::encode(random_bytes(8).map_err(FileError::Io)?);
        let tmp = parent.join(format!(".sunrise-tmp-{suffix}"));
        let write_res = (|| -> Result<(), FileError> {
            let mut f = File::create(&tmp).map_err(|e| FileError::Io(e.to_string()))?;
            f.write_all(bytes)
                .map_err(|e| FileError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| FileError::Io(e.to_string()))?;
            drop(f);
            fs::rename(&tmp, &path).map_err(|e| FileError::Io(e.to_string()))?;
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res?;
        Ok(FileWriteResult {
            path: rel.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            atomic: true,
        })
    }

    pub fn validate_write_text(&self, rel: &str, content: &str) -> Result<(), FileError> {
        let (path, parts) = self.resolve(rel)?;
        if !Self::extension_allowed(rel) {
            return Err(FileError::DisallowedExtension);
        }
        if content.len() > MAX_WRITE_BYTES {
            return Err(FileError::TooLarge);
        }
        if content.contains('\0') {
            return Err(FileError::BinaryRejected);
        }
        if parts.is_empty() {
            return Err(FileError::InvalidPath("a file path is required".into()));
        }
        let parent = path
            .parent()
            .ok_or_else(|| FileError::InvalidPath("missing parent".into()))?;
        let parent_canon = fs::canonicalize(parent).map_err(|_| FileError::NotFound)?;
        if !parent_canon.starts_with(&self.root) {
            return Err(FileError::SymlinkEscape);
        }
        if let Ok(md) = fs::symlink_metadata(&path) {
            if md.file_type().is_symlink() {
                return Err(FileError::SymlinkEscape);
            }
            if !md.is_file() {
                return Err(FileError::NotAFile);
            }
        }
        Ok(())
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.resolve(rel).map(|(p, _)| p.exists()).unwrap_or(false)
    }

    pub fn remove_file(&self, rel: &str) -> Result<(), FileError> {
        if !Self::extension_allowed(rel) {
            return Err(FileError::DisallowedExtension);
        }
        let (path, parts) = self.resolve(rel)?;
        if parts.is_empty() {
            return Err(FileError::InvalidPath("a file path is required".into()));
        }
        let md = fs::symlink_metadata(&path).map_err(|_| FileError::NotFound)?;
        if md.file_type().is_symlink() {
            return Err(FileError::SymlinkEscape);
        }
        if !md.is_file() {
            return Err(FileError::NotAFile);
        }
        fs::remove_file(&path).map_err(|e| FileError::Io(e.to_string()))
    }

    pub fn rename(&self, rel: &str, new_rel: &str) -> Result<(), FileError> {
        if !Self::extension_allowed(rel) || !Self::extension_allowed(new_rel) {
            return Err(FileError::DisallowedExtension);
        }
        let (from, _) = self.resolve(rel)?;
        let (to, _) = self.resolve(new_rel)?;
        let md = fs::symlink_metadata(&from).map_err(|_| FileError::NotFound)?;
        if md.file_type().is_symlink() {
            return Err(FileError::SymlinkEscape);
        }
        if !md.is_file() {
            return Err(FileError::NotAFile);
        }
        fs::rename(&from, &to).map_err(|e| FileError::Io(e.to_string()))
    }
}
