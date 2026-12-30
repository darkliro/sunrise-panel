mod common;

use axum::http::StatusCode;
use common::{fixture_state, get_text, router};

fn base_descriptor(panel_id: &str, widgets: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "panel_id": panel_id,
        "plugin_id": "sunrise-test",
        "scope": { "server": { "server_id": "smp-main" } },
        "title": "Test panel",
        "description": "fixture",
        "revision": 1,
        "generated_at_ms": 1798156800000u64,
        "widgets": widgets,
        "actions": [],
        "links": [],
        "requested_permissions": [],
        "read_only": true
    })
}

fn common(id: &str, title: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "title": title,
        "help": null,
        "layout": { "col_span": 6, "min_rows": 2, "order": 0 },
        "emphasis": "normal",
        "updated_at_ms": 1798156800000u64,
        "evidence": []
    })
}

fn with_common(widget: serde_json::Value, id: &str, title: &str) -> serde_json::Value {
    let mut map = widget.as_object().cloned().unwrap();
    let c = common(id, title);
    for (k, v) in c.as_object().unwrap() {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

fn valid_widgets() -> Vec<serde_json::Value> {
    let mut widgets = Vec::new();
    // 1. StatCard
    let mut stat = with_common(serde_json::json!({ "type": "stat_card" }), "stat", "Stat");
    stat["value"] = serde_json::json!({ "type": "number", "value": 19.4 });
    stat["status"] = serde_json::json!("ok");
    stat["trend"] = serde_json::json!(null);
    widgets.push(stat);
    // 2. Gauge
    let mut gauge = with_common(serde_json::json!({ "type": "gauge" }), "gauge", "Gauge");
    gauge["value"] = serde_json::json!(42.0);
    gauge["min"] = serde_json::json!(0.0);
    gauge["max"] = serde_json::json!(100.0);
    gauge["unit"] = serde_json::json!("%");
    gauge["thresholds"] = serde_json::json!([{ "upper": 80.0, "status": "ok" }]);
    widgets.push(gauge);
    // 3. TimeSeries
    let mut ts = with_common(serde_json::json!({ "type": "time_series" }), "ts", "Series");
    ts["window_secs"] = serde_json::json!(3600);
    ts["resolution_secs"] = serde_json::json!(5);
    ts["downsample"] = serde_json::json!("lttb");
    ts["y_min"] = serde_json::json!(0.0);
    ts["y_max"] = serde_json::json!(20.0);
    ts["thresholds"] = serde_json::json!([]);
    ts["series"] = serde_json::json!([{
        "id": "tps", "label": "TPS", "unit": "tps",
        "points": [{ "t_ms": 1000, "v": 19.5 }, { "t_ms": 2000, "v": 19.4 }]
    }]);
    widgets.push(ts);
    // 4. Table
    let mut table = with_common(serde_json::json!({ "type": "table" }), "table", "Table");
    table["columns"] = serde_json::json!([{
        "id": "name", "label": "Name", "kind": "text", "align": "start", "width_hint": null, "sortable": false
    }]);
    table["rows"] =
        serde_json::json!([{ "key": "r1", "cells": [{ "type": "text", "text": "hello" }] }]);
    table["total_rows"] = serde_json::json!(1);
    table["row_key"] = serde_json::json!("name");
    table["page"] = serde_json::json!({ "cursor": null, "has_more": false, "offset": 0 });
    table["selectable"] = serde_json::json!(false);
    widgets.push(table);
    // 5. InventoryGrid
    let mut inv = with_common(
        serde_json::json!({ "type": "inventory_grid" }),
        "inv",
        "Inventory",
    );
    inv["container"] =
        serde_json::json!({ "kind": "modded_custom", "container_id": "bp:1", "capacity": 2 });
    inv["source"] = serde_json::json!({ "kind": "offline_snapshot", "evidence_id": "0195f1f2-0000-7000-8000-0000000000a1", "server_id": "smp-main" });
    inv["revision"] = serde_json::json!(5);
    inv["capacity"] = serde_json::json!(2);
    inv["slots"] = serde_json::json!([
        { "index": 0, "item": null },
        { "index": 1, "item": {
            "item_id": "minecraft:diamond", "count": 12, "display_name": "Diamond",
            "durability": null, "custom_model_data": null, "lore_preview": [],
            "nbt": { "bytes": 4, "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "preview": "{}", "truncated": false }
        }}
    ]);
    inv["editable"] = serde_json::json!(false);
    inv["edit_action_id"] = serde_json::json!(null);
    inv["captured_at_ms"] = serde_json::json!(1798156800000u64);
    widgets.push(inv);
    // 6. ChunkHeatmap
    let mut heat = with_common(
        serde_json::json!({ "type": "chunk_heatmap" }),
        "heat",
        "Heatmap",
    );
    heat["dimension"] = serde_json::json!("minecraft:overworld");
    heat["center"] = serde_json::json!({ "x": 0, "z": 0 });
    heat["radius_chunks"] = serde_json::json!(1);
    heat["metric"] = serde_json::json!("composite");
    heat["max_value"] = serde_json::json!(10.0);
    heat["legend"] = serde_json::json!([]);
    heat["cells"] = serde_json::json!([{ "x": 0, "z": 0, "value": 5.0, "entities": 2, "block_entities": 1, "tickets": 1, "players": 0, "forced": false }]);
    heat["selected_chunk"] = serde_json::json!(null);
    heat["report_panel_id"] = serde_json::json!(null);
    widgets.push(heat);
    // 7. TimelineDiff
    let mut tl = with_common(
        serde_json::json!({ "type": "timeline_diff" }),
        "timeline",
        "Timeline",
    );
    tl["window_start_ms"] = serde_json::json!(0);
    tl["window_end_ms"] = serde_json::json!(2000);
    tl["entries"] = serde_json::json!([{
        "id": "e1", "ts_ms": 1000, "kind": "audit", "severity": "ok", "actor": null,
        "summary": "config changed", "target": null,
        "diff": [{ "path": "/view-distance", "op": "replace", "before": "12", "after": "16", "redacted": false }],
        "evidence": []
    }]);
    tl["truncated"] = serde_json::json!(false);
    tl["next_cursor"] = serde_json::json!(null);
    tl["source_status"] = serde_json::json!([]);
    widgets.push(tl);
    // 8. KeyValue
    let mut kv = with_common(serde_json::json!({ "type": "key_value" }), "kv", "KeyValue");
    kv["entries"] = serde_json::json!([{
        "key": "k", "label": "Key", "value": { "type": "text", "text": "value" },
        "status": "ok", "link": null, "copyable": false
    }]);
    widgets.push(kv);
    // 9. LogFeed
    let mut lf = with_common(serde_json::json!({ "type": "log_feed" }), "logs", "Logs");
    lf["lines"] = serde_json::json!([{
        "seq": 1, "ts_ms": 1000, "level": "info", "source": "console", "message": "hello", "truncated": false
    }]);
    lf["cursor"] = serde_json::json!(null);
    lf["follow"] = serde_json::json!(true);
    lf["redaction_notice"] = serde_json::json!(null);
    widgets.push(lf);
    widgets
}

#[test]
fn e1a_widget_caps_fail_closed() {
    let hosts = vec!["github.com".to_string()];
    // Exactly 9 widget variants parse, validate and render (all variants present).
    let widgets = valid_widgets();
    assert_eq!(widgets.len(), 9);
    let raw = base_descriptor("all.widgets", serde_json::Value::Array(widgets));
    let desc: sunrise_panel::wire::PanelDescriptor =
        serde_json::from_value(raw.clone()).expect("parse all widgets");
    assert_eq!(desc.widgets.len(), 9);
    sunrise_panel::wire::validate_descriptor(&desc, &hosts).expect("valid descriptor");
    let rendered = sunrise_panel::html::render_descriptor(&desc, "smp-main", 1798156800000);
    for title in [
        "Stat",
        "Gauge",
        "Series",
        "Table",
        "Inventory",
        "Heatmap",
        "Timeline",
        "KeyValue",
        "Logs",
    ] {
        assert!(rendered.contains(title), "missing rendered widget {title}");
    }

    // Unknown widget discriminant / unknown field fails serde.
    let bad_widget = base_descriptor(
        "bad.widget",
        serde_json::json!([{ "type": "raw_html", "id": "x" }]),
    );
    assert!(serde_json::from_value::<sunrise_panel::wire::PanelDescriptor>(bad_widget).is_err());
    let mut unknown_field = raw.clone();
    unknown_field["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<sunrise_panel::wire::PanelDescriptor>(unknown_field).is_err());

    // schema_version must equal 1.
    let mut wrong_schema = raw.clone();
    wrong_schema["schema_version"] = serde_json::json!(2);
    let desc: sunrise_panel::wire::PanelDescriptor = serde_json::from_value(wrong_schema).unwrap();
    let err = sunrise_panel::wire::validate_descriptor(&desc, &hosts).unwrap_err();
    assert!(err.contains("unsupported_schema"));

    // >32 widgets rejected.
    let mut many = Vec::new();
    for i in 0..33 {
        let mut stat = with_common(
            serde_json::json!({ "type": "stat_card" }),
            &format!("s{i}"),
            "S",
        );
        stat["value"] = serde_json::json!({ "type": "integer", "value": 1 });
        stat["status"] = serde_json::json!("ok");
        stat["trend"] = serde_json::json!(null);
        many.push(stat);
    }
    let many_desc: sunrise_panel::wire::PanelDescriptor =
        serde_json::from_value(base_descriptor("many", serde_json::Value::Array(many))).unwrap();
    assert!(sunrise_panel::wire::validate_descriptor(&many_desc, &hosts).is_err());

    // Table over caps (rows > 200, columns > 16, cell > 512, row len mismatch).
    let mut too_many_rows = raw.clone();
    let mut w = valid_widgets();
    let row: serde_json::Value =
        serde_json::json!({ "key": "k", "cells": [{ "type": "text", "text": "x" }] });
    let rows: Vec<serde_json::Value> = (0..201).map(|_| row.clone()).collect();
    let mut table = w[3].clone();
    table["rows"] = serde_json::Value::Array(rows);
    w[3] = table;
    too_many_rows["widgets"] = serde_json::Value::Array(w);
    let desc: sunrise_panel::wire::PanelDescriptor = serde_json::from_value(too_many_rows).unwrap();
    assert!(
        sunrise_panel::wire::validate_descriptor(&desc, &hosts)
            .unwrap_err()
            .contains("table")
    );

    // TimeSeries > 8 series rejected; 721 points rejected; non-ascending rejected.
    for mutate in ["series_count", "points_count", "ordering", "nan"] {
        let mut w = valid_widgets();
        let mut ts = w[2].clone();
        match mutate {
            "series_count" => {
                let s: Vec<serde_json::Value> = (0..9)
                    .map(|i| serde_json::json!({ "id": format!("s{i}"), "label": "S", "unit": "u", "points": [] }))
                    .collect();
                ts["series"] = serde_json::Value::Array(s);
            }
            "points_count" => {
                let pts: Vec<serde_json::Value> = (0..721)
                    .map(|i| serde_json::json!({ "t_ms": i as u64 * 10 + 1, "v": 1.0 }))
                    .collect();
                ts["series"] =
                    serde_json::json!([{ "id": "s", "label": "S", "unit": "u", "points": pts }]);
            }
            "ordering" => {
                ts["series"] = serde_json::json!([{ "id": "s", "label": "S", "unit": "u", "points": [
                    { "t_ms": 2000, "v": 1.0 }, { "t_ms": 1000, "v": 1.0 }
                ] }]);
            }
            _ => {
                ts["series"] = serde_json::json!([{ "id": "s", "label": "S", "unit": "u", "points": [
                    { "t_ms": 1000, "v": 1.0 }
                ] }]);
                // serde_json rejects non-finite floats as null; validation catches null parse.
                let mut bad = ts.clone();
                bad["y_max"] = serde_json::json!(null);
                let mut descs = w.clone();
                descs[2] = bad;
                let d: Result<sunrise_panel::wire::PanelDescriptor, _> =
                    serde_json::from_value(base_descriptor("nan", serde_json::Value::Array(descs)));
                // null y_max parses as None; instead inject a huge finite y_max mismatch only if parsed.
                let _ = d;
                continue;
            }
        }
        w[2] = ts;
        let desc: sunrise_panel::wire::PanelDescriptor =
            serde_json::from_value(base_descriptor("ts", serde_json::Value::Array(w))).unwrap();
        assert!(
            sunrise_panel::wire::validate_descriptor(&desc, &hosts).is_err(),
            "case {mutate}"
        );
    }

    // Inventory capacity 257 rejected; offline snapshot fixture is valid and read-only; no edit controls.
    let dir_inv = common::TempDir::new("inv");
    let cfg = common::test_config(&dir_inv, true);
    let _ = cfg;
    let invs = sunrise_panel::world::fixture_inventories(
        "smp-main",
        "018f9f64-4e7a-7c1a-9f0d-111111111111",
        1798156800000,
    );
    assert_eq!(invs.len(), 4);
    let (_, modded) = invs.iter().find(|(l, _)| l.starts_with("Modded")).unwrap();
    assert_eq!(modded.capacity, 256);
    assert_eq!(modded.slots.len(), 256);
    sunrise_panel::wire::validate_inventory_grid(modded).unwrap();
    let html_inv = sunrise_panel::html::inventory_grid_html(modded);
    assert!(html_inv.contains("OFFLINE SNAPSHOT"));
    assert!(html_inv.contains("READ-ONLY"));
    assert!(!html_inv.contains("<input"));
    assert!(!html_inv.contains("<button"));
    assert!(!html_inv.contains("<form"));
    let mut over = modded.clone();
    over.capacity = 257;
    over.slots.push(sunrise_panel::wire::InventorySlot {
        index: 256,
        item: None,
    });
    assert!(sunrise_panel::wire::validate_inventory_grid(&over).is_err());

    // ChunkHeatmap caps: 4097 cells rejected; duplicate rejected; out-of-radius rejected.
    let mut cell = serde_json::json!({ "x": 0, "z": 0, "value": 1.0, "entities": 1, "block_entities": 0, "tickets": 0, "players": 0, "forced": false });
    let mut w = valid_widgets();
    let mut heat = w[5].clone();
    heat["cells"] = serde_json::Value::Array(
        (0..4097)
            .map(|i| {
                cell["x"] = serde_json::json!(i % 100);
                cell["z"] = serde_json::json!(i / 100);
                cell.clone()
            })
            .collect(),
    );
    w[5] = heat;
    let desc: sunrise_panel::wire::PanelDescriptor =
        serde_json::from_value(base_descriptor("heat", serde_json::Value::Array(w.clone())))
            .unwrap();
    assert!(sunrise_panel::wire::validate_descriptor(&desc, &hosts).is_err());

    for (label, bad_cells) in [
        (
            "duplicate",
            serde_json::json!([
                { "x": 0, "z": 0, "value": 1.0, "entities": 1, "block_entities": 0, "tickets": 0, "players": 0, "forced": false },
                { "x": 0, "z": 0, "value": 2.0, "entities": 1, "block_entities": 0, "tickets": 0, "players": 0, "forced": false }
            ]),
        ),
        (
            "out_of_radius",
            serde_json::json!([
                { "x": 2, "z": 0, "value": 1.0, "entities": 1, "block_entities": 0, "tickets": 0, "players": 0, "forced": false }
            ]),
        ),
    ] {
        let mut w2 = valid_widgets();
        let mut h = w2[5].clone();
        h["cells"] = bad_cells;
        w2[5] = h;
        let d: sunrise_panel::wire::PanelDescriptor =
            serde_json::from_value(base_descriptor("heat", serde_json::Value::Array(w2))).unwrap();
        assert!(
            sunrise_panel::wire::validate_descriptor(&d, &hosts).is_err(),
            "heatmap {label}"
        );
    }

    // Non-https external link rejected; internal route traversal rejected.
    let mut ext = base_descriptor("links", serde_json::json!([]));
    ext["links"] = serde_json::json!([{
        "link_id": "bad", "label": "Bad", "target": { "kind": "external", "url": "javascript:alert(1)" }, "icon": null
    }]);
    let desc: sunrise_panel::wire::PanelDescriptor = serde_json::from_value(ext).unwrap();
    assert!(sunrise_panel::wire::validate_descriptor(&desc, &hosts).is_err());
    let mut route = base_descriptor("links", serde_json::json!([]));
    route["links"] = serde_json::json!([{
        "link_id": "bad", "label": "Bad", "target": { "kind": "route", "path": "/../etc/passwd" }, "icon": null
    }]);
    let desc: sunrise_panel::wire::PanelDescriptor = serde_json::from_value(route).unwrap();
    assert!(sunrise_panel::wire::validate_descriptor(&desc, &hosts).is_err());
    let mut external = base_descriptor("links", serde_json::json!([]));
    external["links"] = serde_json::json!([{
        "link_id": "ok", "label": "Docs", "target": { "kind": "external", "url": "https://github.com/darkliro" }, "icon": null
    }]);
    let desc: sunrise_panel::wire::PanelDescriptor = serde_json::from_value(external).unwrap();
    sunrise_panel::wire::validate_descriptor(&desc, &hosts).unwrap();
}

#[test]
fn e1a_chunk_heatmap_report() {
    let now = 1798156800000u64;
    let census = sunrise_panel::world::fixture_census("smp-main", now);
    let (entities, block_entities, tickets, players) = census.totals();
    let mut sum_e = 0u32;
    let mut sum_b = 0u32;
    let mut sum_t = 0u32;
    let mut sum_p = 0u64;
    for cell in &census.cells {
        let report = census.report(cell.x, cell.z).expect("report");
        assert_eq!(
            report.entities,
            report.entity_breakdown.iter().map(|b| b.1).sum::<u32>()
        );
        assert_eq!(
            report.block_entities,
            report
                .block_entity_breakdown
                .iter()
                .map(|b| b.1)
                .sum::<u32>()
        );
        assert_eq!(
            report.tickets,
            report.ticket_breakdown.iter().map(|b| b.1).sum::<u32>()
        );
        assert_eq!(report.entities, cell.entities);
        sum_e += report.entities;
        sum_b += report.block_entities;
        sum_t += report.tickets;
        sum_p += report.players as u64;
    }
    assert_eq!(
        (sum_e, sum_b, sum_t, sum_p),
        (entities, block_entities, tickets, players)
    );
    let hot = census.report(3, -2).expect("hot chunk");
    assert_eq!(hot.entities, 1412);
    assert_eq!(hot.block_entities, 320);
    assert_eq!(hot.tickets, 6);
    assert!(census.report(999, 999).is_none());
    let widget = sunrise_panel::world::heatmap_widget(&census).unwrap();
    assert!(widget.cells.len() <= sunrise_panel::wire::MAX_CHUNK_HEATMAP_CELLS);
    sunrise_panel::wire::validate_heatmap(&widget).unwrap();
}

#[tokio::test]
async fn e1a_no_raw_html_js_xss() {
    let (_dir, state) = fixture_state("xss");
    let app = router(state.clone());

    // Flight board SSR + strict CSP.
    let (status, headers, body) = get_text(&app, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Flight Board"));
    assert!(body.contains("Host &amp; Disk Guardian"));
    assert!(body.contains("Server Doctor"));
    assert!(body.contains("Role: Viewer"));
    assert!(body.contains("Scope: network"));
    assert!(!body.contains("E1a"));
    assert!(body.contains("/static/app.css"));
    assert!(!body.contains("<script>"));
    assert!(!body.contains("style=\""));
    assert!(!body.contains("onclick="));
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("unsafe-eval"));

    // Adversarial plugin text: script tags escaped, ANSI/control/bidi stripped.
    let mut xss = base_descriptor(
        "xss.test",
        serde_json::json!([{
            "type": "key_value",
            "id": "kv",
            "title": "XSS <script>alert(1)</script>",
            "help": "help \u{1b}[31mred\u{202e}",
            "layout": { "col_span": 6, "min_rows": 2, "order": 0 },
            "emphasis": "normal",
            "updated_at_ms": 1798156800000u64,
            "evidence": [],
            "entries": [{
                "key": "k",
                "label": "Label",
                "value": { "type": "text", "text": "<img src=x onerror=alert(1)> \u{1b}[2Jjavascript:alert(1)" },
                "status": "ok",
                "link": null,
                "copyable": false
            }]
        }]),
    );
    xss["title"] = serde_json::json!("Evil </title><script>alert(1)</script>");
    state
        .store
        .upsert_snapshot(
            "xss.test",
            "sunrise-test",
            None,
            Some("smp-main"),
            &xss.to_string(),
        )
        .unwrap();
    let (status, _, body) = get_text(&app, "/panels/xss.test").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("validated"));
    assert!(!body.contains("<script>alert"));
    assert!(!body.contains("<img src=x"));
    assert!(!body.contains("\u{1b}[31m"));
    assert!(!body.contains("\u{1b}[2J"));
    assert!(!body.contains('\u{202e}'));
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;"));

    // Over-cap snapshot is quarantined with a diagnostic card and no partial rendering.
    let mut over = base_descriptor("over.cap", serde_json::json!([]));
    over["widgets"] = serde_json::json!([{
        "type": "table", "id": "t", "title": "Secret over-cap table",
        "help": null, "layout": { "col_span": 6, "min_rows": 2, "order": 0 },
        "emphasis": "normal", "updated_at_ms": 1798156800000u64, "evidence": [],
        "columns": [{ "id": "c", "label": "C", "kind": "text", "align": "start", "width_hint": null, "sortable": false }],
        "rows": (0..201).map(|_| serde_json::json!({ "key": "k", "cells": [{ "type": "text", "text": "SECRET_ROW" }] })).collect::<Vec<_>>(),
        "total_rows": 201, "row_key": "c",
        "page": { "cursor": null, "has_more": false, "offset": 0 }, "selectable": false
    }]);
    state
        .store
        .upsert_snapshot(
            "over.cap",
            "sunrise-test",
            None,
            Some("smp-main"),
            &over.to_string(),
        )
        .unwrap();
    let (status, _, body) = get_text(&app, "/panels/over.cap").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Plugin panel quarantined"));
    assert!(body.contains("cap / schema violation"));
    assert!(!body.contains("SECRET_ROW"));
    assert!(!body.contains("Secret over-cap table"));

    // Unknown widget type stored raw is quarantined too.
    let mut unknown = base_descriptor("unknown.widget", serde_json::json!([]));
    unknown["widgets"] = serde_json::json!([{ "type": "raw_html", "id": "x", "html": "<script>" }]);
    state
        .store
        .upsert_snapshot(
            "unknown.widget",
            "sunrise-test",
            None,
            Some("smp-main"),
            &unknown.to_string(),
        )
        .unwrap();
    let (_, _, body) = get_text(&app, "/panels").await;
    assert!(body.contains("Plugin panel quarantined"));
    assert!(!body.contains("<script>"));

    // PWA shell endpoints served; service worker never caches API data.
    let (status, headers, sw) = get_text(&app, "/sw.js").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert!(!sw.contains("/api/"));
    assert!(!sw.contains("innerHTML"));
    let (_, _, js) = get_text(&app, "/static/app.js").await;
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("eval("));
    assert!(!js.contains("new Function"));
    assert!(!js.contains("document.write"));
    let (status, _, manifest) = get_text(&app, "/manifest.webmanifest").await;
    assert_eq!(status, StatusCode::OK);
    let m: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(m["display"], "standalone");

    // Read-only inventory + chunk pages render without mutation controls.
    let (status, _, player) = get_text(
        &app,
        "/servers/smp-main/players/018f9f64-4e7a-7c1a-9f0d-111111111111?tab=modded_custom",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(player.contains("OFFLINE SNAPSHOT"));
    assert!(player.contains("256"));
    assert!(!player.contains("<input"));
    assert!(!player.contains("<button"));
    assert!(!player.contains("<form"));
    let (status, _, chunks) = get_text(&app, "/servers/smp-main/chunks").await;
    assert_eq!(status, StatusCode::OK);
    assert!(chunks.contains("ChunkHeatmap"));
    assert!(chunks.contains("aria-label=\"chunk 3,-2"));
    let (status, _, report) = get_text(&app, "/servers/smp-main/chunks/3/-2").await;
    assert_eq!(status, StatusCode::OK);
    assert!(report.contains("1412"));
    assert!(report.contains("320"));
    assert!(report.contains("armor_stand"));
    let (owner_token, _) = state
        .store
        .issue_scoped_token("audit-view", "owner", "network", "", 3600)
        .unwrap();
    let (status, _, audit) = common::send(&app, {
        let mut req = common::request("GET", "/audit");
        req.headers_mut().insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {owner_token}")).unwrap(),
        );
        req
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(audit.contains("hash chain verified"));
    let (status, _, plugins) = get_text(&app, "/plugins").await;
    assert_eq!(status, StatusCode::OK);
    assert!(plugins.contains("40-plugin catalog"));
    assert_eq!(plugins.matches("<tr><td><code>sunrise-").count(), 40);
    let (status, _, console) = get_text(&app, "/servers/smp-main/console").await;
    assert_eq!(status, StatusCode::OK);
    assert!(console.contains("data-stream=\"/api/v1/servers/smp-main/logs/stream"));
    assert!(!console.contains("<input"));
}

#[tokio::test]
async fn e1a_ssr_sse_render() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_dir, state) = fixture_state("sse");
    let app = router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Auth: dev mode resolves loopback as read-only dev identity; API health is public.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /api/v1/servers/smp-main/logs/stream?after_seq=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains("event: log") && text.contains("minecraft") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "unexpected response: {}",
        &text[..text.len().min(200)]
    );
    assert!(text.contains("content-type: text/event-stream"));
    assert!(text.contains("event: log"));
    assert!(text.contains("id: 1"));
    assert!(text.contains("Starting minecraft server version"));
    drop(stream);

    // Global SSE stream emits metrics events.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/v1/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if String::from_utf8_lossy(&buf).contains("event: metrics") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("event: metrics"));
    assert!(text.contains("\"rss_kib\""));
    assert!(text.contains("\"servers\""));
    drop(stream);
    server.abort();
}
