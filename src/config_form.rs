//! Schema-validated TOML/JSON config editor with diff preview and snapshots.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::files::{FileJail, FileRead, FileWriteResult};
use crate::store::sha256_hex;
use crate::wire::{DiffOp, DiffOpKind};

pub const CONFIG_ALLOWLIST: &[&str] = &[
    "server.toml",
    "paper.toml",
    "sunrise.toml",
    "server.json",
    "plugins.json",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatch {
    pub ops: Vec<ConfigPatchOp>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigPatchOp {
    Add { path: String, value: Value },
    Replace { path: String, value: Value },
    Remove { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormField {
    pub key: String,
    pub kind: String,
    pub value: String,
    pub required: bool,
    pub secret: bool,
    pub editable: bool,
    pub allowed_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFormView {
    pub server_id: String,
    pub file: String,
    pub revision: u64,
    pub base_sha256: String,
    pub fields: Vec<FormField>,
    pub snapshots: Vec<ConfigSnapshotSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSnapshotSummary {
    pub snapshot_id: String,
    pub file: String,
    pub sha256: String,
    pub created_at_ms: u64,
    pub evidence_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSnapshotRecord {
    pub id: String,
    pub server_id: String,
    pub file: String,
    pub content: String,
    pub content_sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    pub evidence_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPreview {
    pub server_id: String,
    pub file: String,
    pub base_sha256: String,
    pub new_sha256: String,
    pub valid: bool,
    pub field_errors: Vec<FieldError>,
    pub diff: Vec<DiffOp>,
    pub before: Value,
    pub after: Value,
}

pub fn schema_for(file: &str) -> Option<Value> {
    let secret = json!({ "type": "string", "x-secret": true });
    match file {
        "server.toml" | "server.json" => Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["motd", "max_players", "view_distance"],
            "properties": {
                "motd": { "type": "string", "minLength": 1, "maxLength": 256 },
                "max_players": { "type": "integer", "minimum": 1, "maximum": 10000 },
                "view_distance": { "type": "integer", "minimum": 2, "maximum": 32 },
                "simulation_distance": { "type": "integer", "minimum": 2, "maximum": 32 },
                "online_mode": { "type": "boolean" },
                "pvp": { "type": "boolean" },
                "difficulty": { "type": "string", "enum": ["peaceful", "easy", "normal", "hard"] },
                "gamemode": { "type": "string", "enum": ["survival", "creative", "adventure", "spectator"] },
                "server_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                "rcon": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "enabled": { "type": "boolean" },
                        "password": secret
                    }
                }
            }
        })),
        "paper.toml" => Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["view_distance", "entity_activation_range"],
            "properties": {
                "view_distance": { "type": "integer", "minimum": 2, "maximum": 32 },
                "entity_activation_range": { "type": "integer", "minimum": 1, "maximum": 8 },
                "tick_rate": { "type": "integer", "minimum": 1, "maximum": 20 },
                "save_on_shutdown": { "type": "boolean" }
            }
        })),
        "sunrise.toml" => Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["log_level"],
            "properties": {
                "log_level": { "type": "string", "enum": ["error", "warn", "info", "debug"] },
                "debug": { "type": "boolean" },
                "backup_interval_secs": { "type": "integer", "minimum": 60, "maximum": 86400 },
                "api_token": secret,
                "webhook_url": secret
            }
        })),
        "plugins.json" => Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["plugins"],
            "properties": {
                "plugins": {
                    "type": "array",
                    "maxItems": 64,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "enabled"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1, "maxLength": 64 },
                            "enabled": { "type": "boolean" },
                            "config": { "type": "object" }
                        }
                    }
                }
            }
        })),
        _ => None,
    }
}

pub fn is_allowlisted(file: &str) -> bool {
    let cleaned = file.trim_start_matches("./");
    CONFIG_ALLOWLIST.contains(&cleaned)
}

fn normalize_file(file: &str) -> Result<String, String> {
    let cleaned = file.trim_start_matches("./");
    if !is_allowlisted(cleaned) {
        return Err("config file is not in the allowlist".into());
    }
    Ok(cleaned.to_string())
}

fn is_secret_key(key: &str, schema: Option<&Value>) -> bool {
    if let Some(s) = schema {
        if s.get("x-secret").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        if let Some(child) = s
            .get("properties")
            .and_then(Value::as_object)
            .and_then(|props| props.get(key))
            && child.get("x-secret").and_then(Value::as_bool) == Some(true)
        {
            return true;
        }
    }
    let lower = key.to_ascii_lowercase();
    [
        "token", "password", "secret", "api_key", "apikey", "webhook",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn redact(schema: &Value, value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let props = schema.get("properties").and_then(Value::as_object);
            let mut out = Map::new();
            for (k, v) in map {
                let child_schema = props.and_then(|p| p.get(k));
                if is_secret_key(k, child_schema) {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                    continue;
                }
                let child = child_schema.cloned().unwrap_or_else(|| json!({}));
                out.insert(k.clone(), redact(&child, v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            let child = schema.get("items").cloned().unwrap_or_else(|| json!({}));
            Value::Array(arr.iter().map(|v| redact(&child, v)).collect())
        }
        other => other.clone(),
    }
}

fn type_name(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "boolean".into(),
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer".into(),
        Value::Number(_) => "number".into(),
        Value::String(_) => "string".into(),
        Value::Array(_) => "array".into(),
        Value::Object(_) => "object".into(),
    }
}

pub fn validate(schema: &Value, value: &Value) -> Vec<FieldError> {
    let mut errors = Vec::new();
    validate_at(schema, value, "", &mut errors);
    errors
}

fn push_err(errors: &mut Vec<FieldError>, path: &str, message: String) {
    errors.push(FieldError {
        path: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
        message,
    });
}

fn validate_at(schema: &Value, value: &Value, path: &str, errors: &mut Vec<FieldError>) {
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        let actual = type_name(value);
        let ok = match expected {
            "number" => actual == "number" || actual == "integer",
            other => actual == other,
        };
        if !ok {
            push_err(errors, path, format!("expected {expected}, got {actual}"));
            return;
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
        && !allowed.iter().any(|a| a == value)
    {
        push_err(
            errors,
            path,
            "value is not one of the allowed enum values".into(),
        );
    }
    match value {
        Value::String(s) => {
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
                && (s.chars().count() as u64) < min
            {
                push_err(errors, path, format!("string shorter than {min}"));
            }
            if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
                && (s.chars().count() as u64) > max
            {
                push_err(errors, path, format!("string longer than {max}"));
            }
            if s.contains('\0') || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                push_err(errors, path, "string contains control characters".into());
            }
        }
        Value::Number(n) => {
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
                && n.as_f64().unwrap_or(f64::NAN) < min
            {
                push_err(errors, path, format!("value below minimum {min}"));
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
                && n.as_f64().unwrap_or(f64::NAN) > max
            {
                push_err(errors, path, format!("value above maximum {max}"));
            }
            if schema.get("type").and_then(Value::as_str) == Some("integer") && n.as_i64().is_none()
            {
                push_err(errors, path, "value must be an integer".into());
            }
        }
        Value::Array(arr) => {
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
                && arr.len() as u64 > max
            {
                push_err(errors, path, format!("array exceeds {max} items"));
            }
            if let Some(items) = schema.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    validate_at(items, item, &format!("{path}/{i}"), errors);
                }
            }
        }
        Value::Object(map) => {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(key) {
                        push_err(
                            errors,
                            &format!("{path}/{key}"),
                            "required field is missing".into(),
                        );
                    }
                }
            }
            let props = schema.get("properties").and_then(Value::as_object);
            let allow_additional = schema
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            for (key, child) in map {
                let child_path = format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"));
                match props.and_then(|p| p.get(key)) {
                    Some(child_schema) => validate_at(child_schema, child, &child_path, errors),
                    None if !allow_additional => {
                        push_err(errors, &child_path, "unknown field".into());
                    }
                    None => {}
                }
            }
        }
        _ => {}
    }
}

fn toml_to_json(v: toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s),
        toml::Value::Integer(i) => Value::Number(i.into()),
        toml::Value::Float(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        toml::Value::Boolean(b) => Value::Bool(b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => {
            let mut map = Map::new();
            for (k, v) in t {
                map.insert(k, toml_to_json(v));
            }
            Value::Object(map)
        }
    }
}

fn json_to_toml(v: &Value) -> Result<toml::Value, String> {
    match v {
        Value::Null => Err("TOML does not support null values".into()),
        Value::Bool(b) => Ok(toml::Value::Boolean(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(toml::Value::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(toml::Value::Float(f))
            } else {
                Err("unsupported number".into())
            }
        }
        Value::String(s) => Ok(toml::Value::String(s.clone())),
        Value::Array(a) => {
            let mut out = Vec::new();
            for item in a {
                out.push(json_to_toml(item)?);
            }
            Ok(toml::Value::Array(out))
        }
        Value::Object(map) => {
            let mut table = toml::map::Map::new();
            for (k, item) in map {
                table.insert(k.clone(), json_to_toml(item)?);
            }
            Ok(toml::Value::Table(table))
        }
    }
}

pub fn parse_config(file: &str, content: &str) -> Result<Value, Vec<FieldError>> {
    if file.ends_with(".json") {
        serde_json::from_str::<Value>(content).map_err(|e| {
            vec![FieldError {
                path: "/".into(),
                message: format!("invalid JSON: {e}"),
            }]
        })
    } else {
        toml::from_str::<toml::Value>(content)
            .map(toml_to_json)
            .map_err(|e| {
                vec![FieldError {
                    path: "/".into(),
                    message: format!("invalid TOML: {e}"),
                }]
            })
    }
}

pub fn serialize_config(file: &str, value: &Value) -> Result<String, String> {
    if file.ends_with(".json") {
        let mut out = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        out.push('\n');
        Ok(out)
    } else {
        let toml_value = json_to_toml(value)?;
        let mut out = toml::to_string(&toml_value).map_err(|e| e.to_string())?;
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }
}

fn escape_segment(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

fn unescape_segment(seg: &str) -> String {
    seg.replace("~1", "/").replace("~0", "~")
}

fn patch_segments(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err("patch path must be a non-empty JSON pointer".into());
    }
    if path.len() > 512 || path.contains('\0') {
        return Err("invalid patch path".into());
    }
    let mut out = Vec::new();
    for seg in path[1..].split('/') {
        if seg.is_empty() {
            return Err("empty patch path segment".into());
        }
        out.push(unescape_segment(seg));
    }
    Ok(out)
}

fn apply_op(root: &mut Value, op: &ConfigPatchOp) -> Result<(), String> {
    match op {
        ConfigPatchOp::Add { path, value } => {
            let segs = patch_segments(path)?;
            let (last, parents) = segs.split_last().expect("non-empty path");
            let parent = if parents.is_empty() {
                root
            } else {
                let parent_path = format!(
                    "/{}",
                    parents
                        .iter()
                        .map(|s| escape_segment(s))
                        .collect::<Vec<_>>()
                        .join("/")
                );
                get_mut(root, &parent_path)
                    .ok_or_else(|| format!("missing parent {parent_path}"))?
            };
            match parent {
                Value::Object(map) => {
                    if map.contains_key(last) {
                        return Err(format!("add path already exists: {path}"));
                    }
                    map.insert(last.clone(), value.clone());
                }
                Value::Array(arr) => {
                    if last == "-" {
                        arr.push(value.clone());
                    } else {
                        let idx: usize = last.parse().map_err(|_| "invalid array index")?;
                        if idx > arr.len() {
                            return Err("add array index out of range".into());
                        }
                        arr.insert(idx, value.clone());
                    }
                }
                _ => return Err(format!("add target is not a container: {path}")),
            }
        }
        ConfigPatchOp::Replace { path, value } => {
            let target =
                get_mut(root, path).ok_or_else(|| format!("replace path missing: {path}"))?;
            *target = value.clone();
        }
        ConfigPatchOp::Remove { path } => {
            let segs = patch_segments(path)?;
            let (last, parents) = segs.split_last().expect("non-empty path");
            let parent = if parents.is_empty() {
                root
            } else {
                let parent_path = format!(
                    "/{}",
                    parents
                        .iter()
                        .map(|s| escape_segment(s))
                        .collect::<Vec<_>>()
                        .join("/")
                );
                get_mut(root, &parent_path)
                    .ok_or_else(|| format!("missing parent {parent_path}"))?
            };
            match parent {
                Value::Object(map) => {
                    if map.remove(last).is_none() {
                        return Err(format!("remove path missing: {path}"));
                    }
                }
                Value::Array(arr) => {
                    let idx: usize = last.parse().map_err(|_| "invalid array index")?;
                    if idx >= arr.len() {
                        return Err("remove array index out of range".into());
                    }
                    arr.remove(idx);
                }
                _ => return Err(format!("remove target is not a container: {path}")),
            }
        }
    }
    Ok(())
}

fn get_mut<'a>(root: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    let segs = patch_segments(path).ok()?;
    let mut cur = root;
    for seg in segs {
        match cur {
            Value::Object(map) => cur = map.get_mut(&seg)?,
            Value::Array(arr) => cur = arr.get_mut(seg.parse::<usize>().ok()?)?,
            _ => return None,
        }
    }
    Some(cur)
}

pub fn apply_patch(base: &Value, patch: &ConfigPatch) -> Result<Value, String> {
    if patch.ops.is_empty() {
        return Err("patch must contain at least one operation".into());
    }
    if patch.ops.len() > 64 {
        return Err("patch exceeds 64 operations".into());
    }
    let mut next = base.clone();
    for op in &patch.ops {
        apply_op(&mut next, op)?;
    }
    Ok(next)
}

fn truncate_json(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    if s.chars().count() > 1024 {
        s.chars().take(1024).collect()
    } else {
        s
    }
}

fn diff_at(before: &Value, after: &Value, path: &str, schema: &Value, out: &mut Vec<DiffOp>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(b), Value::Object(a)) => {
            let props = schema.get("properties").and_then(Value::as_object);
            let mut keys: Vec<&String> = b.keys().chain(a.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let child_schema = props
                    .and_then(|p| p.get(key))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let child_path = format!("{}/{}", path, escape_segment(key));
                let secret = is_secret_key(key, props.and_then(|p| p.get(key)));
                match (b.get(key), a.get(key)) {
                    (None, Some(v)) => out.push(DiffOp {
                        path: child_path,
                        op: DiffOpKind::Add,
                        before: None,
                        after: Some(if secret {
                            "[REDACTED]".into()
                        } else {
                            truncate_json(v)
                        }),
                        redacted: secret,
                    }),
                    (Some(v), None) => out.push(DiffOp {
                        path: child_path,
                        op: DiffOpKind::Remove,
                        before: Some(if secret {
                            "[REDACTED]".into()
                        } else {
                            truncate_json(v)
                        }),
                        after: None,
                        redacted: secret,
                    }),
                    (Some(bv), Some(av)) => {
                        if secret {
                            if bv != av {
                                out.push(DiffOp {
                                    path: child_path,
                                    op: DiffOpKind::Replace,
                                    before: Some("[REDACTED]".into()),
                                    after: Some("[REDACTED]".into()),
                                    redacted: true,
                                });
                            }
                        } else {
                            diff_at(bv, av, &child_path, &child_schema, out);
                        }
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(b), Value::Array(a)) => {
            let item_schema = schema.get("items").cloned().unwrap_or_else(|| json!({}));
            let max_len = b.len().max(a.len());
            for i in 0..max_len {
                let child_path = format!("{path}/{i}");
                match (b.get(i), a.get(i)) {
                    (None, Some(v)) => out.push(DiffOp {
                        path: child_path,
                        op: DiffOpKind::Add,
                        before: None,
                        after: Some(truncate_json(v)),
                        redacted: false,
                    }),
                    (Some(v), None) => out.push(DiffOp {
                        path: child_path,
                        op: DiffOpKind::Remove,
                        before: Some(truncate_json(v)),
                        after: None,
                        redacted: false,
                    }),
                    (Some(bv), Some(av)) => diff_at(bv, av, &child_path, &item_schema, out),
                    (None, None) => {}
                }
            }
        }
        _ => out.push(DiffOp {
            path: if path.is_empty() {
                "/".into()
            } else {
                path.to_string()
            },
            op: DiffOpKind::Replace,
            before: Some(truncate_json(before)),
            after: Some(truncate_json(after)),
            redacted: false,
        }),
    }
}

pub fn diff_values(before: &Value, after: &Value, schema: &Value) -> Vec<DiffOp> {
    let mut out = Vec::new();
    diff_at(before, after, "", schema, &mut out);
    out
}

pub fn read_config(root: &Path, file: &str) -> Result<(String, FileRead), String> {
    let file = normalize_file(file)?;
    if schema_for(&file).is_none() {
        return Err("config file has no server-side schema".into());
    }
    let jail = FileJail::open(root).map_err(|e| e.message())?;
    let read = jail.read_text(&file).map_err(|e| e.message())?;
    Ok((file, read))
}

pub fn write_config(jail: &FileJail, file: &str, content: &str) -> Result<FileWriteResult, String> {
    let file = normalize_file(file)?;
    jail.write_text_atomic(&file, content)
        .map_err(|e| e.message())
}

pub fn preview_config(
    root: &Path,
    server_id: &str,
    file: &str,
    patch: &ConfigPatch,
    base_sha256: &str,
) -> Result<ConfigPreview, (u16, String, Vec<FieldError>)> {
    let (file, read) = read_config(root, file).map_err(|e| (400, e, Vec::new()))?;
    let schema = schema_for(&file).ok_or_else(|| (400, "no schema".to_string(), Vec::new()))?;
    if read.sha256 != base_sha256 {
        return Err((
            409,
            "base_sha256 does not match the current config file".into(),
            Vec::new(),
        ));
    }
    let before =
        parse_config(&file, &read.content).map_err(|e| (400, "invalid config".into(), e))?;
    let after = apply_patch(&before, patch).map_err(|e| (400, e, Vec::new()))?;
    let field_errors = validate(&schema, &after);
    let serialized = serialize_config(&file, &after).map_err(|e| (400, e, Vec::new()))?;
    let new_sha = sha256_hex(serialized.as_bytes());
    let diff = diff_values(&before, &after, &schema);
    let redacted_before = redact(&schema, &before);
    let redacted_after = redact(&schema, &after);
    Ok(ConfigPreview {
        server_id: server_id.to_string(),
        file,
        base_sha256: base_sha256.to_string(),
        new_sha256: new_sha,
        valid: field_errors.is_empty(),
        field_errors,
        diff,
        before: redacted_before,
        after: redacted_after,
    })
}

pub fn form_fields(schema: &Value, value: &Value) -> Vec<FormField> {
    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for (key, prop) in props {
        let kind = prop
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("string")
            .to_string();
        let secret = is_secret_key(key, Some(prop));
        let current = value.get(key);
        let value_str = match current {
            Some(_) if secret => "[REDACTED]".into(),
            Some(v) => truncate_json(v),
            None => String::new(),
        };
        let allowed_values = prop
            .get("enum")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        fields.push(FormField {
            key: key.clone(),
            kind,
            value: value_str,
            required: required.iter().any(|r| r == key),
            secret,
            editable: true,
            allowed_values,
        });
    }
    fields.sort_by(|a, b| a.key.cmp(&b.key));
    fields
}
