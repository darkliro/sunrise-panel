//! Server-rendered HTML (no inline script/style) for the read-only panel.

use crate::doctor::Incident;
use crate::fleet::FleetNodeView;
use crate::host::{DirUsage, DiskForecast, HostSample};
use crate::identity::Identity;
use crate::proxy::ProxyView;
use crate::rolling::RollingRestartRun;
use crate::state::{AppState, MetricSample, NodeInfo, ServerInfo};
use crate::wire::{
    self, CellValue, ChunkHeatmap, ContainerRef, DisplayValue, Gauge, HealthStatus, InventoryGrid,
    InventorySource, KeyValue, LinkTarget, LogFeed,
};

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn clean(s: &str, max_chars: usize) -> String {
    esc(&wire::clean_text(s, max_chars))
}

pub fn bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx < UNITS.len() - 1 {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.2} {}", UNITS[idx])
    }
}

pub fn fmt_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

pub fn fmt_ts(ms: u64) -> String {
    let total_secs = ms / 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let (h, m, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    // Howard Hinnant civil-from-days, UTC.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

pub fn fmt_ago(now_ms: u64, ts_ms: u64) -> String {
    let secs = now_ms.saturating_sub(ts_ms) / 1000;
    if now_ms < ts_ms {
        return "just now".into();
    }
    format!("{} ago", fmt_duration(secs))
}

fn status_label(s: &str) -> &str {
    match s {
        "ok" | "online" | "running" => "ok",
        "warn" | "degraded" | "stale" => "warn",
        "crit" | "unreachable" | "down" => "crit",
        _ => "unknown",
    }
}

fn status_slug(s: &str) -> &'static str {
    match status_label(s) {
        "ok" => "ok",
        "warn" => "warn",
        "crit" => "crit",
        _ => "unknown",
    }
}

pub fn badge(status: &str, text: &str) -> String {
    let slug = status_slug(status);
    let glyph = match slug {
        "ok" => "●",
        "warn" => "▲",
        "crit" => "■",
        _ => "○",
    };
    format!(
        "<span class=\"badge badge-{slug}\"><span aria-hidden=\"true\">{glyph}</span> {}</span>",
        clean(text, 80)
    )
}

fn health_badge(h: HealthStatus, text: &str) -> String {
    badge(h.label(), text)
}

#[derive(Debug, Clone)]
pub struct NavItem {
    pub key: &'static str,
    pub href: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct NavGroup {
    pub label: &'static str,
    pub items: Vec<NavItem>,
}

#[derive(Debug, Clone, Default)]
pub struct PageChrome {
    pub role_label: String,
    pub scope_label: String,
    pub nav_groups: Vec<NavGroup>,
    pub servers: Vec<(String, String)>,
    pub current_server: Option<String>,
    pub active_tab: &'static str,
    pub subnav: Vec<NavItem>,
}

fn render_nav_groups(groups: &[NavGroup], active: &str) -> String {
    let mut out = String::new();
    for group in groups {
        out.push_str(&format!(
            "<div class=\"nav-group\"><h2 class=\"nav-group-label\">{}</h2>",
            esc(group.label)
        ));
        for item in &group.items {
            let is_active = item.key == active;
            let cls = if is_active {
                "nav-link is-active"
            } else {
                "nav-link"
            };
            let cur = if is_active {
                " aria-current=\"page\""
            } else {
                ""
            };
            out.push_str(&format!(
                "<a class=\"{cls}\" href=\"{}\"{cur}>{}</a>",
                esc(&item.href),
                esc(&item.label)
            ));
        }
        out.push_str("</div>");
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn page(
    title: &str,
    active: &str,
    identity: &Identity,
    chrome: &PageChrome,
    build_hash: &str,
    rss_kib: u64,
    now_ms: u64,
    tls_mode: &str,
    content: &str,
) -> String {
    let nav_html = render_nav_groups(&chrome.nav_groups, active);
    let mut server_bar = String::new();
    if let Some(current) = &chrome.current_server {
        let mut options = String::new();
        let mut found = false;
        for (id, label) in &chrome.servers {
            let selected = id == current;
            found |= selected;
            options.push_str(&format!(
                "<option value=\"{}\"{}>{}</option>",
                esc(id),
                if selected { " selected" } else { "" },
                esc(label)
            ));
        }
        if !found {
            options.push_str(&format!(
                "<option value=\"{}\" selected>{}</option>",
                esc(current),
                esc(current)
            ));
        }
        let mut subnav = String::new();
        for tab in &chrome.subnav {
            let is_active = tab.key == chrome.active_tab;
            let cls = if is_active {
                "nav-link is-active"
            } else {
                "nav-link"
            };
            let cur = if is_active {
                " aria-current=\"page\""
            } else {
                ""
            };
            subnav.push_str(&format!(
                "<a class=\"{cls}\" href=\"{}\"{cur}>{}</a>",
                esc(&tab.href),
                esc(&tab.label)
            ));
        }
        server_bar = format!(
            "<div class=\"server-bar\"><label class=\"server-switcher\"><span>Server</span>\
<select data-server-switcher aria-label=\"Switch server\">{options}</select></label>\
<nav class=\"server-subnav\" aria-label=\"Server sections\">{subnav}</nav></div>"
        );
    }
    let mobile_nav = if nav_html.is_empty() {
        String::new()
    } else {
        format!(
            "<details class=\"mobile-nav\"><summary>Navigation</summary><nav class=\"mobile-nav-groups\" aria-label=\"Mobile primary\">{nav_html}</nav></details>"
        )
    };
    let role_label = if chrome.role_label.is_empty() {
        "viewer"
    } else {
        chrome.role_label.as_str()
    };
    let scope_label = if chrome.scope_label.is_empty() {
        "none"
    } else {
        chrome.scope_label.as_str()
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"dark light\">\n\
<title>{title} · sunrise-panel</title>\n\
<link rel=\"manifest\" href=\"/manifest.webmanifest\">\n\
<link rel=\"icon\" href=\"/static/icon.svg\" type=\"image/svg+xml\">\n\
<link rel=\"stylesheet\" href=\"/static/app.css\">\n\
<script src=\"/static/app.js\" defer></script>\n\
</head>\n<body>\n<a class=\"skip-link\" href=\"#main\">Skip to content</a>\n\
<header class=\"topbar\">\n\
  <div class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\">☀</span> sunrise-panel</div>\n\
  <div class=\"topbar-meta\">\n\
    <span class=\"pill pill-role\">Role: {role}</span>\n\
    <span class=\"pill pill-scope\">Scope: {scope}</span>\n\
    <span class=\"pill\" data-live=\"rss\">{rss} MiB RSS</span>\n\
    <span class=\"pill\">{tls}</span>\n\
    <span class=\"pill\">{who} · {src}</span>\n\
  </div>\n\
</header>\n\
<div class=\"shell\">\n\
<nav class=\"rail\" aria-label=\"Primary\">{nav}</nav>\n\
<main id=\"main\" class=\"content\">{mobile_nav}{server_bar}{content}</main>\n\
</div>\n\
<footer class=\"footer\">\n\
  <span>sunrise-panel {ver} · build <code>{build}</code></span>\n\
  <span>Read-only observability · role {role} · scope {scope} · server time {ts}</span>\n\
  <span>Served from local state · <a href=\"/api/v1/health\">health</a></span>\n\
</footer>\n\
</body>\n</html>\n",
        title = esc(title),
        rss = rss_kib / 1024,
        tls = esc(tls_mode),
        who = clean(&identity.display_name, 64),
        src = esc(identity.source_label()),
        role = esc(role_label),
        scope = esc(scope_label),
        nav = nav_html,
        mobile_nav = mobile_nav,
        server_bar = server_bar,
        ver = env!("CARGO_PKG_VERSION"),
        build = esc(build_hash),
        ts = esc(&fmt_ts(now_ms)),
    )
}

pub fn sec(title: &str, inner: &str) -> String {
    format!(
        "<section class=\"card\"><div class=\"card-head\"><h2>{}</h2></div>{inner}</section>",
        clean(title, 120)
    )
}

pub fn stat_card(label: &str, value: &str, status: &str, sub: &str) -> String {
    format!(
        "<div class=\"stat-card status-{}\">\n<div class=\"stat-label\">{}</div>\n\
<div class=\"stat-value\">{}</div>\n<div class=\"stat-sub\">{}</div>\n</div>",
        status_slug(status),
        clean(label, 64),
        clean(value, 64),
        clean(sub, 120)
    )
}

pub fn progress_bar(pct: f64, status: &str, label: &str) -> String {
    let p = if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    format!(
        "<div class=\"bar-row\"><progress class=\"bar status-{}\" max=\"100\" value=\"{:.1}\" aria-label=\"{}\"></progress><span class=\"bar-label\">{:.1}%</span></div>",
        status_slug(status),
        p,
        clean(label, 64),
        p
    )
}

pub fn line_chart(points: &[(u64, f64)], min: f64, max: f64, unit: &str, label: &str) -> String {
    if points.is_empty() {
        return "<p class=\"muted\">collecting — no samples yet</p>".into();
    }
    let w = 640.0f64;
    let h = 160.0f64;
    let pad = 12.0f64;
    let t0 = points.first().map(|p| p.0).unwrap_or(0);
    let t1 = points.last().map(|p| p.0).unwrap_or(t0 + 1).max(t0 + 1);
    let span = (max - min).max(1e-9);
    let n = points.len();
    let mut poly = String::new();
    for (i, (t, v)) in points.iter().enumerate() {
        let x = pad + (w - 2.0 * pad) * (*t as f64 - t0 as f64) / (t1 - t0) as f64;
        let y = pad + (h - 2.0 * pad) * (1.0 - ((*v).clamp(min, max) - min) / span);
        if i > 0 {
            poly.push(' ');
        }
        poly.push_str(&format!("{x:.1},{y:.1}"));
        if n > 400 && i % 2 == 1 {
            // keep SVG bounded; validation still enforces <=720 points
        }
    }
    let last = points.last().map(|p| p.1).unwrap_or(0.0);
    let mut rows = String::new();
    for (t, v) in points.iter().step_by(points.len().div_ceil(12).max(1)) {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{:.2} {}</td></tr>",
            esc(&fmt_ts(*t)),
            v,
            esc(unit)
        ));
    }
    format!(
        "<figure class=\"chart\"><figcaption>{} · current <strong>{:.2} {}</strong></figcaption>\
<svg viewBox=\"0 0 {w:.0} {h:.0}\" role=\"img\" aria-label=\"{} line chart\" class=\"spark\">\
<rect x=\"{pad}\" y=\"{pad}\" width=\"{iw}\" height=\"{ih}\" class=\"chart-frame\"/>\
<polyline points=\"{poly}\" fill=\"none\" class=\"chart-line\"/></svg>\
<details class=\"chart-data\"><summary>Data table ({} samples)</summary>\
<table class=\"data-table\"><thead><tr><th scope=\"col\">Time</th><th scope=\"col\">Value</th></tr></thead>\
<tbody>{rows}</tbody></table></details></figure>",
        clean(label, 80),
        last,
        esc(unit),
        clean(label, 80),
        points.len(),
        iw = w - 2.0 * pad,
        ih = h - 2.0 * pad,
    )
}

fn display_value(v: &DisplayValue) -> String {
    match v {
        DisplayValue::Text { text } => clean(text, 256),
        DisplayValue::Integer { value } => value.to_string(),
        DisplayValue::Number { value } => format!("{value:.2}"),
        DisplayValue::Bytes { value } => bytes_human(*value),
        DisplayValue::DurationMs { value } => format!("{value} ms"),
        DisplayValue::Percent { value } => format!("{value:.1}%"),
        DisplayValue::Ratio { num, den } => format!("{num}/{den}"),
    }
}

fn link_html(link: &wire::PanelLink) -> String {
    match &link.target {
        LinkTarget::Route { path } => {
            format!(
                "<a class=\"btn-link\" href=\"{}\">{}</a>",
                esc(path),
                clean(&link.label, 64)
            )
        }
        LinkTarget::Panel { panel_id, .. } => format!(
            "<a class=\"btn-link\" href=\"/panels/{}\">{}</a>",
            esc(panel_id),
            clean(&link.label, 64)
        ),
        LinkTarget::External { url } => format!(
            "<a class=\"btn-link\" href=\"{}\" rel=\"noopener noreferrer nofollow\" target=\"_blank\">{}</a>",
            esc(url),
            clean(&link.label, 64)
        ),
    }
}

fn cell_html(c: &CellValue) -> String {
    match c {
        CellValue::Text { text } => clean(text, 512),
        CellValue::Number { value } => format!("{value:.2}"),
        CellValue::Integer { value } => value.to_string(),
        CellValue::TimestampMs { value } => esc(&fmt_ts(*value)),
        CellValue::Bytes { value } => bytes_human(*value),
        CellValue::DurationMs { value } => format!("{value} ms"),
        CellValue::Status { status, label } => health_badge(*status, label),
        CellValue::PlayerRef { player_id, name } => format!(
            "<a href=\"/servers/smp-main/players/{}\">{}</a>",
            esc(player_id),
            clean(name, 64)
        ),
        CellValue::Link { link } => link_html(link),
        CellValue::Badge { label, tone } => {
            let s = match tone {
                wire::Emphasis::Crit => "crit",
                wire::Emphasis::Warn => "warn",
                wire::Emphasis::Primary => "ok",
                wire::Emphasis::Normal => "unknown",
            };
            badge(s, label)
        }
        CellValue::Empty => "<span class=\"muted\">—</span>".into(),
    }
}

fn widget_shell(common: &wire::WidgetCommon, body: &str) -> String {
    let emphasis = match common.emphasis {
        wire::Emphasis::Normal => "normal",
        wire::Emphasis::Primary => "primary",
        wire::Emphasis::Warn => "warn",
        wire::Emphasis::Crit => "crit",
    };
    let help = match &common.help {
        Some(h) if !h.is_empty() => format!("<p class=\"widget-help\">{}</p>", clean(h, 512)),
        _ => String::new(),
    };
    format!(
        "<section class=\"widget col-span-{emphasis}\" aria-label=\"{}\">\
<header class=\"widget-head\"><h3>{}</h3><span class=\"muted\">updated {}</span></header>\
{help}<div class=\"widget-body\">{body}</div></section>",
        clean(&common.title, 128),
        clean(&common.title, 128),
        esc(&fmt_ts(common.updated_at_ms)),
    )
}

pub fn inventory_grid_html(grid: &InventoryGrid) -> String {
    let (source_badge, source_detail) = match &grid.source {
        InventorySource::Live { server_id, node_id } => (
            badge("ok", &format!("LIVE · revision {}", grid.revision)),
            format!(
                "server {server_id} · node {node_id} · captured {}",
                fmt_ts(grid.captured_at_ms)
            ),
        ),
        InventorySource::OfflineSnapshot {
            evidence_id,
            server_id,
        } => {
            let sha = grid
                .common
                .evidence
                .first()
                .map(|e| e.sha256.clone())
                .unwrap_or_else(|| "(see evidence record)".into());
            (
                badge("unknown", "OFFLINE SNAPSHOT · READ-ONLY"),
                format!(
                    "evidence {evidence_id} · server {server_id} · sha256 {sha} · captured {}",
                    fmt_ts(grid.captured_at_ms)
                ),
            )
        }
    };
    let container = match &grid.container {
        ContainerRef::PlayerInventory { player_id } => format!("Player inventory · {player_id}"),
        ContainerRef::PlayerEnderChest { player_id } => format!("Ender chest · {player_id}"),
        ContainerRef::PlayerArmor { player_id } => format!("Armor · {player_id}"),
        ContainerRef::BlockContainer {
            dimension,
            x,
            y,
            z,
            block_entity,
        } => format!(
            "{} @ {x},{y},{z} {}",
            clean(dimension, 128),
            clean(block_entity.as_deref().unwrap_or(""), 64)
        ),
        ContainerRef::ModdedCustom {
            container_id,
            capacity,
        } => {
            format!(
                "Modded container {} · {capacity} slots",
                clean(container_id, 128)
            )
        }
    };
    let mut slots = String::new();
    for slot in &grid.slots {
        match &slot.item {
            Some(item) => {
                let name = item.display_name.as_deref().unwrap_or(&item.item_id);
                let durability = match &item.durability {
                    Some(d) if d.max > 0 => format!(
                        "<span class=\"durability\">durability {}/{} ({}%)</span>",
                        d.damage,
                        d.max,
                        (100u64.saturating_sub(d.damage as u64 * 100 / d.max as u64))
                    ),
                    _ => String::new(),
                };
                let lore = if item.lore_preview.is_empty() {
                    String::new()
                } else {
                    format!("<span class=\"lore\">{}</span>", clean(&item.lore_preview.join(" / "), 256))
                };
                slots.push_str(&format!(
                    "<li class=\"inv-slot is-filled\" aria-label=\"Slot {}: {} ×{}\">\
<span class=\"slot-index\">{}</span>\
<span class=\"slot-name\">{}</span>\
<span class=\"slot-id\">{}</span>\
<span class=\"slot-count\">×{}</span>{durability}{lore}\
<details class=\"nbt\"><summary>NBT</summary><pre>{} · {} bytes · sha256 {}</pre></details></li>",
                    slot.index,
                    clean(name, 128),
                    item.count,
                    slot.index,
                    clean(name, 128),
                    clean(&item.item_id, 128),
                    item.count,
                    clean(&item.nbt.preview, 2048),
                    item.nbt.bytes,
                    esc(&item.nbt.sha256),
                ));
            }
            None => slots.push_str(&format!(
                "<li class=\"inv-slot\" aria-label=\"Slot {}: empty\"><span class=\"slot-index\">{}</span><span class=\"muted\">empty</span></li>",
                slot.index, slot.index
            )),
        }
    }
    format!(
        "<div class=\"inv-wrap\">\
<div class=\"inv-meta\"><span>{container}</span>{source_badge}<span class=\"muted\">{source_detail}</span>\
<span class=\"muted\">capacity {}/{} · host-enforced read-only (no edit controls)</span></div>\
<ol class=\"inv-grid\" aria-label=\"{} inventory slots ({} slots)\">{slots}</ol></div>",
        grid.capacity,
        wire::MAX_INVENTORY_SLOTS,
        clean(&grid.common.title, 128),
        grid.capacity,
    )
}

pub fn heatmap_table_html(h: &ChunkHeatmap, server_id: &str) -> String {
    let r = h.radius_chunks as i32;
    let max = h.max_value.max(1e-9);
    let mut rows = String::new();
    for z in (h.center.z - r)..=(h.center.z + r) {
        rows.push_str("<tr><th scope=\"row\">");
        rows.push_str(&z.to_string());
        rows.push_str("</th>");
        for x in (h.center.x - r)..=(h.center.x + r) {
            let cell = h.cells.iter().find(|c| c.x == x && c.z == z);
            match cell {
                Some(c) => {
                    let ratio = (c.value / max).clamp(0.0, 1.0);
                    let bucket = if ratio == 0.0 {
                        0
                    } else if ratio < 0.25 {
                        1
                    } else if ratio < 0.55 {
                        2
                    } else if ratio < 0.85 {
                        3
                    } else {
                        4
                    };
                    let forced = if c.forced { " forced" } else { "" };
                    rows.push_str(&format!(
                        "<td class=\"heat heat-{bucket}{forced}\"><a href=\"/servers/{}/chunks/{}/{}\" \
aria-label=\"chunk {},{} value {:.1}: {} entities, {} block entities, {} tickets, {} players{}\">{:.0}</a></td>",
                        esc(server_id),
                        c.x,
                        c.z,
                        c.x,
                        c.z,
                        c.value,
                        c.entities,
                        c.block_entities,
                        c.tickets,
                        c.players,
                        if c.forced { ", forced" } else { "" },
                        c.value
                    ));
                }
                None => rows.push_str("<td class=\"heat heat-empty\"><span aria-label=\"not loaded or no data\">·</span></td>"),
            }
        }
        rows.push_str("</tr>");
    }
    let mut legend = String::new();
    for b in &h.legend {
        legend.push_str(&format!(
            "<li>{} ({:.0}–{:.0})</li>",
            health_badge(b.status, &b.label),
            b.min,
            b.max
        ));
    }
    format!(
        "<div class=\"heatmap-wrap\"><p class=\"muted\">{} · center ({}, {}) · radius {} · metric {:?}</p>\
<div class=\"heatmap-scroll\"><table class=\"heatmap\"><caption>Chunk heatmap; values are {}. Cells link to ChunkReport. Shift/hatch marks forced chunks plus text label.</caption><tbody>{rows}</tbody></table></div>\
<ul class=\"legend\">{legend}</ul></div>",
        clean(&h.dimension, 128),
        h.center.x,
        h.center.z,
        h.radius_chunks,
        h.metric,
        clean(h.common.title.as_str(), 80),
    )
}

pub fn render_widget(w: &wire::PanelWidget, server_id: &str, now_ms: u64) -> String {
    match w {
        wire::PanelWidget::StatCard(s) => {
            let trend = match &s.trend {
                Some(t) => format!(
                    "{} {:.2} {} / {}",
                    match t.direction {
                        wire::TrendDirection::Up => "up",
                        wire::TrendDirection::Down => "down",
                        wire::TrendDirection::Flat => "flat",
                    },
                    t.delta.unwrap_or(0.0),
                    clean(t.delta_unit.as_deref().unwrap_or(""), 32),
                    fmt_duration(t.window_secs as u64)
                ),
                None => String::new(),
            };
            widget_shell(
                &s.common,
                &stat_card(
                    &s.common.title,
                    &display_value(&s.value),
                    s.status.label(),
                    &trend,
                ),
            )
        }
        wire::PanelWidget::Gauge(g) => widget_shell(&g.common, &gauge_body(g)),
        wire::PanelWidget::TimeSeries(ts) => {
            let mut body = String::new();
            for series in &ts.series {
                let pts: Vec<(u64, f64)> = series.points.iter().map(|p| (p.t_ms, p.v)).collect();
                let ymin = ts.y_min.unwrap_or_else(|| {
                    pts.iter()
                        .map(|p| p.1)
                        .fold(f64::INFINITY, f64::min)
                        .min(0.0)
                });
                let ymax = ts.y_max.unwrap_or_else(|| {
                    pts.iter()
                        .map(|p| p.1)
                        .fold(f64::NEG_INFINITY, f64::max)
                        .max(ymin + 1.0)
                });
                body.push_str(&line_chart(&pts, ymin, ymax, &series.unit, &series.label));
            }
            widget_shell(&ts.common, &body)
        }
        wire::PanelWidget::Table(t) => {
            let mut head = String::new();
            for c in &t.columns {
                head.push_str(&format!(
                    "<th scope=\"col\" class=\"align-{:?}\">{}</th>",
                    c.align,
                    clean(&c.label, 64)
                ));
            }
            let mut rows = String::new();
            if t.rows.is_empty() {
                rows.push_str(&format!(
                    "<tr><td colspan=\"{}\" class=\"muted\">No rows in this panel page.</td></tr>",
                    t.columns.len().max(1)
                ));
            }
            for row in &t.rows {
                rows.push_str("<tr>");
                for cell in &row.cells {
                    rows.push_str(&format!("<td>{}</td>", cell_html(cell)));
                }
                rows.push_str("</tr>");
            }
            widget_shell(
                &t.common,
                &format!(
                    "<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>\
<p class=\"muted\">showing {} of {} rows{}</p>",
                    t.rows.len(),
                    t.total_rows,
                    if t.page.has_more {
                        " (more available; read-only cursor page)"
                    } else {
                        ""
                    }
                ),
            )
        }
        wire::PanelWidget::InventoryGrid(g) => widget_shell(&g.common, &inventory_grid_html(g)),
        wire::PanelWidget::ChunkHeatmap(h) => {
            widget_shell(&h.common, &heatmap_table_html(h, server_id))
        }
        wire::PanelWidget::TimelineDiff(t) => {
            let mut rows = String::new();
            if t.entries.is_empty() {
                rows.push_str(
                    "<tr><td colspan=\"5\" class=\"muted\">No timeline entries.</td></tr>",
                );
            }
            for e in &t.entries {
                let diff = e
                    .diff
                    .iter()
                    .map(|d| {
                        format!(
                            "{} {:?}: {} → {}",
                            d.path,
                            d.op,
                            d.before.as_deref().unwrap_or("∅"),
                            d.after.as_deref().unwrap_or("∅")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&fmt_ts(e.ts_ms)),
                    health_badge(e.severity, &format!("{:?}", e.kind)),
                    clean(&e.summary, 256),
                    clean(
                        &e.actor
                            .as_ref()
                            .map(|a| a.label.clone())
                            .unwrap_or_default(),
                        64
                    ),
                    clean(&diff, 512),
                ));
            }
            widget_shell(
                &t.common,
                &format!(
                    "<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Time</th><th scope=\"col\">Kind</th><th scope=\"col\">Summary</th><th scope=\"col\">Actor</th><th scope=\"col\">Diff</th></tr></thead><tbody>{rows}</tbody></table></div>"
                ),
            )
        }
        wire::PanelWidget::KeyValue(kv) => widget_shell(&kv.common, &keyvalue_body(kv)),
        wire::PanelWidget::LogFeed(lf) => widget_shell(&lf.common, &logfeed_body(lf, now_ms)),
    }
}

fn gauge_body(g: &Gauge) -> String {
    let pct = (g.value - g.min) / (g.max - g.min) * 100.0;
    let status = g
        .thresholds
        .iter()
        .find(|t| g.value <= t.upper)
        .map(|t| t.status.label())
        .unwrap_or("ok");
    format!(
        "{}<p class=\"gauge-value\"><strong>{:.2}</strong> {} <span class=\"muted\">(range {:.1}–{:.1})</span></p>",
        progress_bar(pct, status, &g.common.title),
        g.value,
        clean(&g.unit, 32),
        g.min,
        g.max
    )
}

fn keyvalue_body(kv: &KeyValue) -> String {
    let mut out = String::from("<dl class=\"kv\">");
    for e in &kv.entries {
        out.push_str(&format!(
            "<dt>{}</dt><dd>{}{}{}</dd>",
            clean(&e.label, 64),
            e.status
                .map(|s| format!("{} ", health_badge(s, s.label())))
                .unwrap_or_default(),
            display_value(&e.value),
            e.link
                .as_ref()
                .map(|l| format!(" {}", link_html(l)))
                .unwrap_or_default()
        ));
    }
    out.push_str("</dl>");
    out
}

fn logfeed_body(lf: &LogFeed, _now_ms: u64) -> String {
    let mut lines = String::new();
    for l in &lf.lines {
        lines.push_str(&format!(
            "<span class=\"log-line log-{:?}\"><span class=\"log-seq\">{}</span><span class=\"log-ts\">{}</span><span class=\"log-src\">[{}]</span> {}</span>\n",
            l.level,
            l.seq,
            esc(&fmt_ts(l.ts_ms)),
            clean(&l.source, 64),
            clean(&l.message, 2048)
        ));
    }
    let notice = lf
        .redaction_notice
        .as_deref()
        .map(|n| format!("<p class=\"muted\">{}</p>", clean(n, 256)))
        .unwrap_or_default();
    format!("{notice}<pre class=\"logfeed\" tabindex=\"0\">{lines}</pre>")
}

pub fn render_server_doctor(incidents: &[Incident], now_ms: u64) -> String {
    if incidents.is_empty() {
        return "<p class=\"muted\">No crash artifacts recorded.</p>".into();
    }
    let mut out = String::from("<div class=\"incident-list\">");
    for inc in incidents {
        let corr = if inc.correlations.is_empty() {
            "<span class=\"muted\">no correlated events</span>".into()
        } else {
            inc.correlations
                .iter()
                .map(|c| format!("<li>{}</li>", clean(c, 200)))
                .collect::<Vec<_>>()
                .join("")
        };
        let ev = inc
            .evidence_href
            .as_deref()
            .map(|h| format!("<a class=\"btn-link\" href=\"{}\">evidence</a>", esc(h)))
            .unwrap_or_else(|| "<span class=\"muted\">artifact unavailable</span>".into());
        out.push_str(&format!(
            "<article class=\"incident\"><header>{} <strong>{}</strong><span class=\"muted\">{}</span></header>\
<p>{}</p><p class=\"muted\">artifact {} · {}</p>\
<ul class=\"corr\">{corr}</ul><div>{ev}</div></article>",
            health_badge(
                match inc.severity.as_str() {
                    "crit" => HealthStatus::Crit,
                    "warn" => HealthStatus::Warn,
                    "ok" => HealthStatus::Ok,
                    _ => HealthStatus::Unknown,
                },
                inc.kind.label()
            ),
            clean(&inc.title, 120),
            esc(&fmt_ago(now_ms, inc.ts_ms)),
            clean(&inc.summary, 256),
            clean(&inc.artifact, 128),
            esc(&fmt_ts(inc.ts_ms)),
        ));
    }
    out.push_str("</div>");
    out
}

pub fn render_host_guardian(
    node: &NodeInfo,
    latest: Option<&HostSample>,
    forecast: &DiskForecast,
    dirs: &[DirUsage],
    now_ms: u64,
) -> String {
    let Some(s) = latest else {
        return format!(
            "<p class=\"muted\">No host snapshot yet for {}. Status: {}. Unreachable nodes show last snapshot with age; nothing is faked as zero.</p>",
            clean(&node.label, 120),
            clean(&node.status, 40)
        );
    };
    let ram_pct = if s.ram_total_bytes > 0 {
        s.ram_used_bytes as f64 / s.ram_total_bytes as f64 * 100.0
    } else {
        0.0
    };
    let disk_pct = if s.disk_total_bytes > 0 {
        s.disk_used_bytes as f64 / s.disk_total_bytes as f64 * 100.0
    } else {
        0.0
    };
    let inode_pct = if s.disk_total_inodes > 0 {
        s.disk_used_inodes as f64 / s.disk_total_inodes as f64 * 100.0
    } else {
        0.0
    };
    let rel = |v: f64| {
        if v > 60.0 {
            "crit"
        } else if v > 35.0 {
            "warn"
        } else {
            "ok"
        }
    };
    let forecast_html = match forecast.status.as_str() {
        "insufficient_data" => format!(
            "<p>{} <span class=\"muted\">collecting {} of {} required</span></p>",
            badge("unknown", "insufficient data"),
            fmt_duration(forecast.have_secs),
            fmt_duration(forecast.need_secs)
        ),
        "never_full" => format!(
            "<p>{} <span class=\"muted\">slope {:.2} GiB/day · {} observed</span></p>",
            badge("ok", "no growth trend"),
            forecast.slope_bytes_per_day / 1_073_741_824.0,
            fmt_duration(forecast.have_secs)
        ),
        _ => format!(
            "<dl class=\"kv\"><dt>Disk full (100%)</dt><dd><strong>{} days</strong> (±{:.1}d) {}</dd>\
<dt>80% threshold</dt><dd>{} days</dd><dt>90% threshold</dt><dd>{} days</dd>\
<dt>EWMA slope</dt><dd>{:.2} GiB/day · {} observed</dd></dl>",
            forecast
                .days_to_full
                .map(|d| format!("{d:.1}"))
                .unwrap_or_else(|| "—".into()),
            forecast.confidence_days,
            badge("warn", "forecast"),
            forecast
                .days_to_80
                .map(|d| format!("{d:.1}"))
                .unwrap_or_else(|| "—".into()),
            forecast
                .days_to_90
                .map(|d| format!("{d:.1}"))
                .unwrap_or_else(|| "—".into()),
            forecast.slope_bytes_per_day / 1_073_741_824.0,
            fmt_duration(forecast.have_secs)
        ),
    };
    let mut dir_rows = String::new();
    if dirs.is_empty() {
        dir_rows.push_str("<tr><td colspan=\"4\" class=\"muted\">No directory paths configured for this node.</td></tr>");
    }
    for d in dirs {
        match (&d.bytes, &d.error) {
            (Some(b), _) => dir_rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                clean(&d.path, 120),
                bytes_human(*b),
                d.files,
                health_badge(HealthStatus::Ok, "available")
            )),
            (None, err) => dir_rows.push_str(&format!(
                "<tr><td>{}</td><td>—</td><td>—</td><td>{}</td></tr>",
                clean(&d.path, 120),
                health_badge(
                    HealthStatus::Unknown,
                    &format!("error: {}", err.as_deref().unwrap_or("inaccessible"))
                )
            )),
        }
    }
    format!(
        "<div class=\"guardian-grid\">\
<div class=\"metric-block\"><h4>CPU</h4>{}<p><strong>{:.1}%</strong> · steal {:.1}% · load {:.2}</p></div>\
<div class=\"metric-block\"><h4>RAM</h4>{}<p>{} / {} · swap {} / {}</p></div>\
<div class=\"metric-block\"><h4>Disk (root)</h4>{}<p>{} / {} · forecast: {}</p></div>\
<div class=\"metric-block\"><h4>Inodes</h4>{}<p>{} / {}</p></div>\
<div class=\"metric-block\"><h4>NVMe / disk util</h4>{}<p><strong>{:.1}%</strong></p></div>\
</div>\
<p class=\"muted\">snapshot {} · status {}</p>\
<h4>Disk-full forecast</h4><div class=\"forecast\">{forecast_html}</div>\
<h4>Per-directory breakdown</h4>\
<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Path</th><th scope=\"col\">Size</th><th scope=\"col\">Files</th><th scope=\"col\">Read status</th></tr></thead><tbody>{dir_rows}</tbody></table></div>",
        progress_bar(s.cpu_pct, rel(s.cpu_pct + s.steal_pct), "CPU usage"),
        s.cpu_pct,
        s.steal_pct,
        s.load_1,
        progress_bar(ram_pct, rel(ram_pct), "RAM usage"),
        bytes_human(s.ram_used_bytes),
        bytes_human(s.ram_total_bytes),
        bytes_human(s.swap_used_bytes),
        bytes_human(s.swap_total_bytes),
        progress_bar(
            disk_pct,
            if disk_pct > 90.0 {
                "crit"
            } else if disk_pct > 80.0 {
                "warn"
            } else {
                "ok"
            },
            "Disk usage"
        ),
        bytes_human(s.disk_used_bytes),
        bytes_human(s.disk_total_bytes),
        forecast.status,
        progress_bar(
            inode_pct,
            if inode_pct > 90.0 {
                "crit"
            } else if inode_pct > 80.0 {
                "warn"
            } else {
                "ok"
            },
            "Inode usage"
        ),
        s.disk_used_inodes,
        s.disk_total_inodes,
        progress_bar(s.nvme_util_pct, rel(s.nvme_util_pct), "NVMe utilization"),
        s.nvme_util_pct,
        esc(&fmt_ago(now_ms, s.t_ms)),
        clean(&node.status, 40),
    )
}

pub fn metrics_chart_html(series: &[MetricSample], now_ms: u64) -> String {
    if series.is_empty() {
        return "<p class=\"muted\">collecting — no samples yet (never faked as zero)</p>".into();
    }
    let tps: Vec<(u64, f64)> = series.iter().map(|m| (m.t_ms, m.tps)).collect();
    let mspt: Vec<(u64, f64)> = series.iter().map(|m| (m.t_ms, m.mspt)).collect();
    let rss_mib: Vec<(u64, f64)> = series
        .iter()
        .map(|m| (m.t_ms, m.rss_bytes as f64 / 1_048_576.0))
        .collect();
    let last = series.last().copied().unwrap_or(MetricSample {
        t_ms: now_ms,
        tps: 0.0,
        mspt: 0.0,
        rss_bytes: 0,
    });
    let tps_status = if last.tps < 15.0 {
        "crit"
    } else if last.tps < 18.0 {
        "warn"
    } else {
        "ok"
    };
    let mspt_status = if last.mspt > 50.0 {
        "crit"
    } else if last.mspt > 35.0 {
        "warn"
    } else {
        "ok"
    };
    let rss_status = if last.rss_bytes > 6 * 1024 * 1024 * 1024 {
        "crit"
    } else if last.rss_bytes > 4 * 1024 * 1024 * 1024 {
        "warn"
    } else {
        "ok"
    };
    format!(
        "<div class=\"kpi-row\">{} {} {}</div>\
<div class=\"charts\">{}{}{}</div>",
        stat_card(
            "TPS (1m)",
            &format!("{:.2}", last.tps),
            tps_status,
            "warn < 18 · crit < 15"
        ),
        stat_card(
            "MSPT p95",
            &format!("{:.1} ms", last.mspt),
            mspt_status,
            "warn > 35ms · crit > 50ms"
        ),
        stat_card(
            "Server RSS",
            &bytes_human(last.rss_bytes),
            rss_status,
            "fixture server process"
        ),
        line_chart(&tps, 0.0, 20.0, "tps", "TPS",),
        line_chart(
            &mspt,
            0.0,
            mspt.iter().map(|p| p.1).fold(60.0, f64::max),
            "ms",
            "MSPT"
        ),
        line_chart(
            &rss_mib,
            0.0,
            rss_mib.iter().map(|p| p.1).fold(800.0, f64::max),
            "MiB",
            "RSS"
        ),
    )
}

pub fn server_card(s: &ServerInfo, latest: Option<MetricSample>, now_ms: u64) -> String {
    let st = match s.status.as_str() {
        "running" if latest.is_some_and(|m| m.tps < 18.0) => "warn",
        "running" => "ok",
        "degraded" => "warn",
        _ => "unknown",
    };
    let metrics = match latest {
        Some(m) => format!(
            "TPS {:.2} · MSPT {:.1} ms · RSS {} · {}",
            m.tps,
            m.mspt,
            bytes_human(m.rss_bytes),
            fmt_ago(now_ms, m.t_ms)
        ),
        None => "collecting — awaiting first sample (not zero)".into(),
    };
    format!(
        "<article class=\"server-card\"><header><a href=\"/servers/{}\">{}</a> {}</header>\
<p class=\"muted\">{} · {} · {}/{} players</p><p>{}</p>\
<div class=\"links\"><a class=\"btn-link\" href=\"/servers/{}/console\">Console</a>\
<a class=\"btn-link\" href=\"/servers/{}/chunks\">Chunks</a>\
<a class=\"btn-link\" href=\"/servers/{}/panels\">Panels</a></div></article>",
        esc(&s.server_id),
        clean(&s.label, 120),
        badge(st, &s.status),
        clean(&s.server_id, 64),
        clean(&s.version, 64),
        s.online_players,
        s.max_players,
        esc(&metrics),
        esc(&s.server_id),
        esc(&s.server_id),
        esc(&s.server_id),
    )
}

pub fn render_descriptor(desc: &wire::PanelDescriptor, server_id: &str, now_ms: u64) -> String {
    let mut widgets = desc.widgets.clone();
    widgets.sort_by_key(|w| wire::widget_common(w).layout.order);
    let mut body = String::new();
    for w in &widgets {
        body.push_str(&render_widget(w, server_id, now_ms));
    }
    let links = if desc.links.is_empty() {
        String::new()
    } else {
        let items: String = desc
            .links
            .iter()
            .map(|l| format!("<li>{}</li>", link_html(l)))
            .collect();
        format!("<ul class=\"panel-links\">{items}</ul>")
    };
    format!(
        "<section class=\"panel-descriptor\" data-panel-id=\"{}\">\
<header class=\"panel-head\"><h2>{}</h2>{}<p class=\"muted\">plugin {} · revision {} · generated {} · read_only={} · validated ✓</p></header>\
<p>{}</p><div class=\"widget-grid\">{body}</div>{links}</section>",
        esc(&desc.panel_id),
        clean(&desc.title, 128),
        badge("ok", "validated"),
        clean(&desc.plugin_id, 64),
        desc.revision,
        esc(&fmt_ts(desc.generated_at_ms)),
        desc.read_only,
        desc.description
            .as_deref()
            .map(|d| clean(d, 512))
            .unwrap_or_default(),
    )
}

pub fn diagnostic_card(panel_id: &str, error: &str) -> String {
    format!(
        "<section class=\"card diagnostic\" role=\"alert\"><header><h2>Plugin panel quarantined</h2>{}</header>\
<p>Panel <code>{}</code> was hidden because its descriptor failed host validation. No partial content is rendered.</p>\
<p class=\"muted\">diagnostic: {}</p></section>",
        badge("crit", "cap / schema violation"),
        clean(panel_id, 64),
        clean(error, 256),
    )
}

pub fn render_fleet(nodes: &[FleetNodeView], now_ms: u64) -> String {
    if nodes.is_empty() {
        return "<p class=\"muted\">No nodes enrolled or visible in your scope yet.</p>".into();
    }
    let mut rows = String::new();
    for n in nodes {
        let ram = match (n.ram_used_bytes, n.ram_total_bytes) {
            (Some(u), Some(t)) if t > 0 => format!("{} / {}", bytes_human(u), bytes_human(t)),
            _ => "—".into(),
        };
        let disk = match (n.disk_used_bytes, n.disk_total_bytes) {
            (Some(u), Some(t)) if t > 0 => format!("{} / {}", bytes_human(u), bytes_human(t)),
            _ => "—".into(),
        };
        let net = match (n.net_rx_bytes_per_sec, n.net_tx_bytes_per_sec) {
            (Some(rx), Some(tx)) => {
                format!("{}/s rx · {}/s tx", bytes_human(rx), bytes_human(tx))
            }
            _ => "—".into(),
        };
        let stale_note = if n.stale {
            format!(
                "{} stale snapshot · age {} · actions disabled ({})",
                badge(&n.status, &n.status),
                n.age_ms
                    .map(fmt_duration)
                    .unwrap_or_else(|| "unknown".into()),
                clean(n.stale_reason.as_deref().unwrap_or("node_unreachable"), 64)
            )
        } else {
            format!(
                "{} last seen {}",
                badge(&n.status, &n.status),
                n.last_seen_ms
                    .map(|ts| format!("{} ({})", fmt_ts(ts), fmt_ago(now_ms, ts)))
                    .unwrap_or_else(|| "never".into())
            )
        };
        let units = if n.systemd_units.is_empty() {
            "—".to_string()
        } else {
            n.systemd_units
                .iter()
                .map(|u| {
                    format!(
                        "{} {}",
                        if u.active { "●" } else { "■" },
                        clean(&format!("{} ({})", u.unit, u.state), 120)
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };
        let instances = if n.game_instances.is_empty() {
            "—".to_string()
        } else {
            n.game_instances
                .iter()
                .map(|g| {
                    format!(
                        "{} {} · CPU {:.1}% · RSS {} · {} players{}",
                        clean(&g.server_id, 64),
                        if g.attributed {
                            "attributed"
                        } else {
                            "unattributed"
                        },
                        g.cpu_pct,
                        bytes_human(g.rss_bytes),
                        g.online_players
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "—".into()),
                        g.tps.map(|t| format!(" · TPS {t:.1}")).unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"/nodes/{id}\">{label}</a><br><span class=\"muted\">{id} · {ip}</span></td><td>{stale_note}</td>\
<td>{cpu}</td><td>{steal}</td><td>{ram}</td><td>{disk}<br>NVMe {nvme}</td><td>{net}</td><td>{units}</td><td>{instances}</td></tr>",
            id = esc(&n.node_id),
            label = clean(&n.label, 80),
            ip = clean(&n.tailnet_ip, 40),
            cpu = n
                .cpu_pct
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "—".into()),
            steal = n
                .steal_pct
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "—".into()),
            nvme = n
                .nvme_util_pct
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "—".into()),
        ));
    }
    format!(
        "<div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Node</th><th scope=\"col\">Health</th><th scope=\"col\">CPU</th><th scope=\"col\">Steal</th><th scope=\"col\">RAM</th><th scope=\"col\">NVMe disk</th><th scope=\"col\">Network</th><th scope=\"col\">systemd units</th><th scope=\"col\">Game instances</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )
}

pub fn render_proxy_control_room(proxies: &[ProxyView], now_ms: u64) -> String {
    if proxies.is_empty() {
        return "<section class=\"card\"><p class=\"empty-state\">No proxy registered in your scope.</p></section>".into();
    }
    let mut out = String::new();
    for p in proxies {
        let state = &p.state;
        let mut rows = String::new();
        if state.backends.is_empty() {
            rows.push_str(
                "<tr><td colspan=\"7\" class=\"muted\">No backends configured.</td></tr>",
            );
        }
        for b in &state.backends {
            let remaining = b
                .drain_remaining_secs(now_ms)
                .map(|s| format!("{s}s remaining"))
                .unwrap_or_else(|| "—".into());
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                clean(&b.backend_id, 64),
                clean(&b.address, 128),
                clean(b.server_id.as_deref().unwrap_or("—"), 64),
                b.weight,
                b.online_players,
                badge(if b.draining { "warn" } else { "ok" }, &b.status),
                remaining,
            ));
        }
        let forced = if state.forced_hosts.is_empty() {
            "<p class=\"muted\">No forced hosts configured.</p>".to_string()
        } else {
            let items: String = state
                .forced_hosts
                .iter()
                .map(|f| {
                    format!(
                        "<li>{} → {}</li>",
                        clean(&f.host, 128),
                        clean(&f.backend_id, 64)
                    )
                })
                .collect();
            format!("<ul>{items}</ul>")
        };
        let stale_note = if p.stale {
            format!(
                "<p>{} stale read-only · actions disabled ({})</p>",
                badge("warn", "stale"),
                clean(p.stale_reason.as_deref().unwrap_or("node_unreachable"), 64)
            )
        } else {
            format!(
                "<p>{} live · revision {}</p>",
                badge("ok", "online"),
                state.revision
            )
        };
        out.push_str(&format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Proxy {id}</h2><span class=\"muted\">{provider} · {stale_note}</span></div>\
<section><h3>Backends</h3><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Backend</th><th scope=\"col\">Address</th><th scope=\"col\">Server</th><th scope=\"col\">Weight</th><th scope=\"col\">Players</th><th scope=\"col\">Health</th><th scope=\"col\">Drain countdown</th></tr></thead><tbody>{rows}</tbody></table></div></section>\
<section><h3>Forced hosts</h3>{forced}</section>\
<section><h3>MOTD / fallback</h3><p>{motd}</p><p class=\"muted\">Player cap {cap} · maintenance {maint} · \"{mmsg}\"</p></section>\
<p class=\"muted\">Typed actions: <code>proxy_backend_add</code>, <code>proxy_backend_drain</code>, <code>proxy_backend_undrain</code>, <code>proxy_backend_remove</code>, <code>proxy_forced_hosts_set</code>, <code>proxy_motd_set</code>, <code>proxy_cap_set</code>, <code>proxy_maintenance_set</code>, <code>proxy_transfer_player</code> through the action API. Reason, step-up, revision CAS and audit enforced server-side.</p></section>",
            id = esc(&state.proxy_id),
            provider = clean(&state.provider, 32),
            motd = clean(&state.motd, 512),
            cap = state.player_cap,
            maint = if state.maintenance { "enabled" } else { "off" },
            mmsg = clean(&state.maintenance_message, 256),
        ));
    }
    out
}

pub fn render_rolling_restarts(runs: &[RollingRestartRun], now_ms: u64) -> String {
    if runs.is_empty() {
        return "<section class=\"card\"><p class=\"muted\">No rolling restarts recorded yet. Start a run with <code>rolling_restart_start</code> (maxUnavailable=1 enforced).</p></section>".into();
    }
    let mut rows = String::new();
    for r in runs {
        let transitions: String = r
            .transitions
            .iter()
            .map(|t| {
                format!(
                    "{} {}:{} {}",
                    fmt_ts(t.ts_ms),
                    clean(&t.server_id, 64),
                    clean(&t.step, 32),
                    clean(&t.status, 32)
                )
            })
            .collect::<Vec<_>>()
            .join("<br>");
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            clean(&r.group_id, 64),
            badge(
                match r.status.as_str() {
                    "completed" => "ok",
                    "aborted" => "crit",
                    "paused" => "warn",
                    _ => "ok",
                },
                &r.status
            ),
            clean(r.current_server().unwrap_or("—"), 64),
            clean(&r.current_step, 32),
            fmt_duration(now_ms.saturating_sub(r.step_started_ms) / 1000),
            clean(r.next_server().unwrap_or("—"), 64),
            clean(r.failed_server.as_deref().unwrap_or("—"), 64),
            r.down_server
                .as_deref()
                .map(|s| format!("down: {}", clean(s, 64)))
                .unwrap_or_else(|| "none down".into()),
            transitions,
        ));
    }
    format!(
        "<section class=\"card\"><div class=\"table-scroll\"><table class=\"data-table\"><thead><tr><th scope=\"col\">Group</th><th scope=\"col\">Status</th><th scope=\"col\">Current server</th><th scope=\"col\">Step</th><th scope=\"col\">Elapsed</th><th scope=\"col\">Next server</th><th scope=\"col\">Failed server</th><th scope=\"col\">Availability</th><th scope=\"col\">Transitions</th></tr></thead><tbody>{rows}</tbody></table></div></section>"
    )
}

pub fn nav_defaults(state: &AppState) -> (Option<String>, Option<String>) {
    (
        state.servers().first().map(|s| s.server_id.clone()),
        state.nodes.first().map(|n| n.node_id.clone()),
    )
}
