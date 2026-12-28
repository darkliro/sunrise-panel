//! Offline, read-only Server Doctor crash artifact parser and event correlator.

use std::path::Path;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    JvmCrash,
    OomKill,
    PanicWatchdog,
    Segfault,
    Unavailable,
}

impl IncidentKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::JvmCrash => "JVM crash",
            Self::OomKill => "OOM kill",
            Self::PanicWatchdog => "Panic / watchdog",
            Self::Segfault => "Segfault",
            Self::Unavailable => "Artifact unavailable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub kind: IncidentKind,
    pub severity: String,
    pub ts_ms: u64,
    pub title: String,
    pub summary: String,
    pub artifact: String,
    #[serde(default)]
    pub server_id: Option<String>,
    pub available: bool,
    pub reason: Option<String>,
    pub evidence_href: Option<String>,
    pub correlations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TimelineHint {
    pub ts_ms: u64,
    pub label: String,
    pub kind: String,
}

fn file_ts_ms(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn make_id(artifact: &str, ts_ms: u64) -> String {
    // deterministic UUID-shaped evidence id derived from artifact path + mtime
    let digest = crate::store::sha256_hex(format!("{artifact}:{ts_ms}").as_bytes());
    format!(
        "{}-{}-{}-{}-{}",
        &digest[0..8],
        &digest[8..12],
        &digest[12..16],
        &digest[16..20],
        &digest[20..32]
    )
}

fn summarize(name: &str, content: &str) -> String {
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| l.chars().any(|c| c.is_alphanumeric()))
        .unwrap_or(name);
    let clean: String = line.chars().filter(|c| !c.is_control()).take(180).collect();
    clean
}

pub fn classify_artifact(
    name: &str,
    bytes: &[u8],
) -> Result<(IncidentKind, String, &'static str), String> {
    if bytes.is_empty() {
        return Err("empty crash artifact".into());
    }
    let content = String::from_utf8_lossy(bytes);
    if content.trim().is_empty() {
        return Err("blank crash artifact".into());
    }
    if content.contains('\u{0}') {
        return Err("corrupt crash artifact (binary NUL bytes)".into());
    }
    let lower = content.to_ascii_lowercase();
    let is_hs_err = name.starts_with("hs_err") || lower.contains("fatal error has been detected");
    let kind = if lower.contains("oom-kill")
        || lower.contains("out of memory: kill")
        || lower.contains("killed process")
        || lower.contains("memory cgroup out of memory")
    {
        IncidentKind::OomKill
    } else if lower.contains("watchdog")
        || lower.contains("panic")
        || lower.contains("server thread blocked")
    {
        IncidentKind::PanicWatchdog
    } else if is_hs_err {
        IncidentKind::JvmCrash
    } else if lower.contains("segfault")
        || lower.contains("segmentation fault")
        || lower.contains("sigsegv")
    {
        IncidentKind::Segfault
    } else {
        return Err("unrecognized crash artifact".into());
    };
    let severity = match kind {
        IncidentKind::JvmCrash | IncidentKind::OomKill | IncidentKind::Segfault => "crit",
        IncidentKind::PanicWatchdog => "warn",
        IncidentKind::Unavailable => "unknown",
    };
    Ok((kind, summarize(name, &content), severity))
}

fn correlate(ts_ms: u64, hints: &[TimelineHint]) -> Vec<String> {
    let window_ms = 10 * 60 * 1000;
    hints
        .iter()
        .filter(|h| h.ts_ms.abs_diff(ts_ms) <= window_ms)
        .filter(|h| {
            let k = h.kind.to_ascii_lowercase();
            let l = h.label.to_ascii_lowercase();
            k.contains("backup")
                || k.contains("config")
                || k.contains("deploy")
                || k.contains("crash")
                || k.contains("plugin")
                || l.contains("backup")
                || l.contains("config")
                || l.contains("deploy")
                || l.contains("restart")
                || l.contains("plugin")
        })
        .map(|h| format!("{} @ {}", h.label, h.ts_ms))
        .collect()
}

pub fn scan_crash_dir(dir: &Path, hints: &[TimelineHint]) -> Vec<Incident> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return vec![Incident {
            id: make_id(&dir.display().to_string(), 0),
            kind: IncidentKind::Unavailable,
            severity: "unknown".into(),
            ts_ms: 0,
            title: "Crash artifact directory unavailable".into(),
            summary: format!("cannot read {}", dir.display()),
            artifact: dir.display().to_string(),
            server_id: None,
            available: false,
            reason: Some("directory unreadable".into()),
            evidence_href: None,
            correlations: Vec::new(),
        }];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let ts_ms = file_ts_ms(&meta);
        let id = make_id(&path.display().to_string(), ts_ms);
        let parsed = std::fs::read(&path)
            .map_err(|e| format!("unreadable: {e}"))
            .and_then(|bytes| classify_artifact(&name, &bytes));
        match parsed {
            Ok((kind, summary, severity)) => out.push(Incident {
                id: id.clone(),
                kind,
                severity: severity.into(),
                ts_ms,
                title: kind.label().to_string(),
                summary,
                artifact: name,
                server_id: None,
                available: true,
                reason: None,
                evidence_href: Some(format!("/evidence/{id}")),
                correlations: correlate(ts_ms, hints),
            }),
            Err(reason) => out.push(Incident {
                id,
                kind: IncidentKind::Unavailable,
                severity: "unknown".into(),
                ts_ms,
                title: "Corrupt crash artifact".into(),
                summary: reason.clone(),
                artifact: name,
                server_id: None,
                available: false,
                reason: Some(reason),
                evidence_href: None,
                correlations: Vec::new(),
            }),
        }
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.ts_ms));
    out
}

pub fn fixture_incidents(now_ms: u64) -> Vec<Incident> {
    let mk = |id: &str,
              kind: IncidentKind,
              sev: &str,
              ago_ms: u64,
              server_id: &str,
              summary: &str,
              corr: Vec<&str>| {
        Incident {
            id: id.into(),
            kind,
            severity: sev.into(),
            ts_ms: now_ms.saturating_sub(ago_ms),
            title: kind.label().to_string(),
            summary: summary.into(),
            artifact: format!("fixture-{id}.log"),
            server_id: Some(server_id.to_string()),
            available: true,
            reason: None,
            evidence_href: Some(format!("/evidence/{id}")),
            correlations: corr.into_iter().map(str::to_string).collect(),
        }
    };
    vec![
        mk(
            "0195f1f2-0000-7000-8000-00000000a001",
            IncidentKind::PanicWatchdog,
            "warn",
            3 * 60 * 1000,
            "smp-main",
            "Server thread watchdog stall 214ms; backup started 14:31 correlated with disk I/O saturation",
            vec!["backup started (14:31)", "disk I/O saturation"],
        ),
        mk(
            "0195f1f2-0000-7000-8000-00000000a002",
            IncidentKind::JvmCrash,
            "crit",
            26 * 60 * 60 * 1000,
            "smp-main",
            "hs_err_pid1841.log: SIGSEGV in C2 compiler thread during chunk unload",
            vec!["config edit: view-distance 12 -> 16"],
        ),
        mk(
            "0195f1f2-0000-7000-8000-00000000a003",
            IncidentKind::OomKill,
            "crit",
            3 * 24 * 60 * 60 * 1000,
            "events",
            "oom-kill: Killed process 2210 (java) total-vm:9.4G anon-rss:7.8G",
            vec!["backup archive started"],
        ),
    ]
}
