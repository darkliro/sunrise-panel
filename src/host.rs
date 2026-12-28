//! Host & Disk Guardian collectors (procfs/statvfs, no shell) and disk-full forecast.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostSample {
    pub node_id: String,
    pub t_ms: u64,
    pub cpu_pct: f64,
    pub steal_pct: f64,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_used_inodes: u64,
    pub disk_total_inodes: u64,
    pub nvme_util_pct: f64,
    pub load_1: f64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HostCollector {
    prev_cpu: Mutex<Option<(u64, u64, u64, u64)>>,
    prev_io: Mutex<HashMap<String, u64>>,
    prev_t: Mutex<u64>,
}

impl HostCollector {
    pub fn collect(&self, node_id: &str, now_ms: u64) -> HostSample {
        let (total, idle, steal) = read_cpu_times();
        let (cpu_pct, steal_pct) = {
            let mut prev = self.prev_cpu.lock().unwrap_or_else(|p| p.into_inner());
            let out = match *prev {
                Some((pt, pi, ps, _)) if total > pt => {
                    let dt = (total - pt) as f64;
                    let di = idle.saturating_sub(pi) as f64;
                    let ds = steal.saturating_sub(ps) as f64;
                    let cpu = ((dt - di) / dt * 100.0).clamp(0.0, 100.0);
                    let st = (ds / dt * 100.0).clamp(0.0, 100.0);
                    (cpu, st)
                }
                _ => (0.0, 0.0),
            };
            *prev = Some((total, idle, steal, now_ms));
            out
        };
        let mem = read_meminfo();
        let ram_total = mem.get("MemTotal").copied().unwrap_or(0) * 1024;
        let ram_avail = mem.get("MemAvailable").copied().unwrap_or(0) * 1024;
        let ram_used = ram_total.saturating_sub(ram_avail);
        let swap_total = mem.get("SwapTotal").copied().unwrap_or(0) * 1024;
        let swap_free = mem.get("SwapFree").copied().unwrap_or(0) * 1024;
        let swap_used = swap_total.saturating_sub(swap_free);
        let (disk_used, disk_total, used_inodes, total_inodes) = read_root_disk();
        let nvme_util = self.read_disk_util(now_ms);
        let load_1 = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .unwrap_or(0.0);
        HostSample {
            node_id: node_id.to_string(),
            t_ms: now_ms,
            cpu_pct,
            steal_pct,
            ram_used_bytes: ram_used,
            ram_total_bytes: ram_total,
            swap_used_bytes: swap_used,
            swap_total_bytes: swap_total,
            disk_used_bytes: disk_used,
            disk_total_bytes: disk_total,
            disk_used_inodes: used_inodes,
            disk_total_inodes: total_inodes,
            nvme_util_pct: nvme_util,
            load_1,
        }
    }

    fn read_disk_util(&self, now_ms: u64) -> f64 {
        let stats = read_disk_io_ticks();
        let mut prev = self.prev_io.lock().unwrap_or_else(|p| p.into_inner());
        let mut prev_t = self.prev_t.lock().unwrap_or_else(|p| p.into_inner());
        let dt = now_ms.saturating_sub(*prev_t).max(1) as f64;
        let out = if *prev_t == 0 {
            0.0
        } else {
            let mut max_util: f64 = 0.0;
            for (dev, ticks) in &stats {
                if let Some(old) = prev.get(dev) {
                    let util = (ticks.saturating_sub(*old) as f64 / dt * 100.0).clamp(0.0, 100.0);
                    max_util = max_util.max(util);
                }
            }
            max_util
        };
        *prev = stats;
        *prev_t = now_ms;
        out
    }
}

pub fn read_cpu_times() -> (u64, u64, u64) {
    let raw = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let line = raw.lines().find(|l| l.starts_with("cpu ")).unwrap_or("");
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse().ok())
        .collect();
    if vals.len() < 8 {
        return (0, 0, 0);
    }
    // user nice system idle iowait irq softirq steal [guest guest_nice]
    let total: u64 = vals.iter().take(8).sum();
    let idle = vals[3].saturating_add(vals[4]);
    let steal = vals[7];
    (total, idle, steal)
}

pub fn read_meminfo() -> HashMap<String, u64> {
    let raw = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut out = HashMap::new();
    for line in raw.lines() {
        let mut parts = line.splitn(2, ':');
        let Some(key) = parts.next() else { continue };
        let Some(rest) = parts.next() else { continue };
        if let Some(kb) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        {
            out.insert(key.trim().to_string(), kb);
        }
    }
    out
}

#[cfg(unix)]
fn read_root_disk() -> (u64, u64, u64, u64) {
    use nix::sys::statvfs::statvfs;
    match statvfs("/") {
        Ok(s) => {
            let frsize = s.fragment_size();
            let total = s.blocks().saturating_mul(frsize);
            let avail = s.blocks_available().saturating_mul(frsize);
            let used = total.saturating_sub(avail);
            let inodes_total = s.files();
            let inodes_free = s.files_available();
            let used_inodes = inodes_total.saturating_sub(inodes_free);
            (used, total, used_inodes, inodes_total)
        }
        Err(_) => (0, 0, 0, 0),
    }
}

#[cfg(not(unix))]
fn read_root_disk() -> (u64, u64, u64, u64) {
    (0, 0, 0, 0)
}

pub fn read_disk_io_ticks() -> HashMap<String, u64> {
    let raw = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
    let mut out = HashMap::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 14 {
            continue;
        }
        let dev = parts[2];
        if (dev.starts_with("nvme") || dev.starts_with("sd") || dev.starts_with("vd"))
            && let Ok(ticks) = parts[12].parse::<u64>()
        {
            out.insert(dev.to_string(), ticks);
        }
    }
    out
}

pub fn current_rss_kib() -> u64 {
    let raw = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirUsage {
    pub path: String,
    pub bytes: Option<u64>,
    pub files: u64,
    pub error: Option<String>,
}

pub fn scan_dir(path: &Path) -> Result<(u64, u64), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("unavailable: {e}"))?;
    if !meta.is_dir() {
        return Err("not a directory".into());
    }
    let mut stack = vec![path.to_path_buf()];
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut seen = 0u32;
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("read entry: {e}"))?;
            seen += 1;
            if seen > 50_000 {
                return Ok((bytes, files));
            }
            let md = std::fs::symlink_metadata(entry.path()).map_err(|e| format!("stat: {e}"))?;
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(entry.path());
            } else if md.is_file() {
                bytes = bytes.saturating_add(md.len());
                files += 1;
            }
        }
    }
    Ok((bytes, files))
}

pub fn dir_usage(paths: &[&str]) -> Vec<DirUsage> {
    paths
        .iter()
        .map(|p| match scan_dir(Path::new(p)) {
            Ok((bytes, files)) => DirUsage {
                path: (*p).to_string(),
                bytes: Some(bytes),
                files,
                error: None,
            },
            Err(e) => DirUsage {
                path: (*p).to_string(),
                bytes: None,
                files: 0,
                error: Some(e),
            },
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskForecast {
    pub status: String,
    pub have_secs: u64,
    pub need_secs: u64,
    pub slope_bytes_per_day: f64,
    pub current_used_bytes: u64,
    pub total_bytes: u64,
    pub days_to_80: Option<f64>,
    pub days_to_90: Option<f64>,
    pub days_to_full: Option<f64>,
    pub confidence_days: f64,
    pub window_secs: u64,
}

pub const FORECAST_MIN_SPAN_SECS: u64 = 1800;
pub const FORECAST_WINDOW_SECS: u64 = 24 * 3600;

/// Deterministic EWMA-slope disk-full forecast over up to 24h of samples.
/// Reports insufficient data until the window spans at least 30 minutes.
pub fn forecast_disk(samples: &[(u64, u64, u64)], now_ms: u64) -> DiskForecast {
    let mut pts: Vec<(u64, u64, u64)> = samples
        .iter()
        .copied()
        .filter(|(t, _, _)| *t <= now_ms && *t + FORECAST_WINDOW_SECS * 1000 >= now_ms)
        .collect();
    pts.sort_by_key(|p| p.0);
    let (current_used, total) = samples
        .iter()
        .max_by_key(|p| p.0)
        .map(|(_, u, t)| (*u, *t))
        .unwrap_or((0, 0));
    let base = DiskForecast {
        status: "insufficient_data".into(),
        have_secs: 0,
        need_secs: FORECAST_MIN_SPAN_SECS,
        slope_bytes_per_day: 0.0,
        current_used_bytes: current_used,
        total_bytes: total,
        days_to_80: None,
        days_to_90: None,
        days_to_full: None,
        confidence_days: 0.0,
        window_secs: FORECAST_WINDOW_SECS,
    };
    if pts.len() < 2 {
        return base;
    }
    let span_ms = pts[pts.len() - 1].0.saturating_sub(pts[0].0);
    let have_secs = span_ms / 1000;
    if span_ms < FORECAST_MIN_SPAN_SECS * 1000 {
        return DiskForecast { have_secs, ..base };
    }
    let mut ewma = 0.0f64;
    let mut initialized = false;
    for pair in pts.windows(2) {
        let dt_s = (pair[1].0.saturating_sub(pair[0].0)) as f64 / 1000.0;
        if dt_s <= 0.0 {
            continue;
        }
        let used_delta = pair[1].1 as f64 - pair[0].1 as f64;
        let slope = used_delta / dt_s;
        if !initialized {
            ewma = slope;
            initialized = true;
        } else {
            ewma = 0.3 * slope + 0.7 * ewma;
        }
    }
    let slope_per_day = ewma * 86_400.0;
    if ewma <= 1e-6 {
        return DiskForecast {
            status: "never_full".into(),
            have_secs,
            slope_bytes_per_day: slope_per_day,
            ..base
        };
    }
    let remaining = |frac: f64| -> Option<f64> {
        let threshold = total as f64 * frac;
        if current_used as f64 >= threshold {
            Some(0.0)
        } else {
            Some(((threshold - current_used as f64) / ewma / 86_400.0).max(0.0))
        }
    };
    let days_to_full = remaining(1.0);
    let confidence_days = days_to_full.map(|d| (d * 0.15).max(0.25)).unwrap_or(0.5);
    DiskForecast {
        status: "estimated".into(),
        have_secs,
        slope_bytes_per_day: slope_per_day,
        days_to_80: remaining(0.8),
        days_to_90: remaining(0.9),
        days_to_full,
        confidence_days,
        ..base
    }
}
