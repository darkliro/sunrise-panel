mod common;

use std::path::Path;

use common::TempDir;
use sunrise_panel::doctor::{IncidentKind, TimelineHint, scan_crash_dir};
use sunrise_panel::host::{
    FORECAST_MIN_SPAN_SECS, current_rss_kib, dir_usage, forecast_disk, scan_dir,
};

#[test]
fn e1a_host_disk_guardian_forecast() {
    let now = 1_800_000_000_000u64;
    let total = 1_000_000_000_000u64;

    // Collecting window shorter than 30 min reports insufficient data, not a fake ETA.
    let short: Vec<(u64, u64, u64)> = (0..10)
        .map(|i| {
            (
                now - (9 - i) * 60_000,
                500_000_000_000 + i * 1_000_000,
                total,
            )
        })
        .collect();
    let f = forecast_disk(&short, now);
    assert_eq!(f.status, "insufficient_data");
    assert_eq!(f.need_secs, FORECAST_MIN_SPAN_SECS);
    assert!(f.have_secs < FORECAST_MIN_SPAN_SECS);
    assert!(f.days_to_full.is_none());

    // 60 min linear growth at 100 MB/min = 144 GB/day.
    let growth_per_ms = 100_000_000.0 / 60_000.0;
    let samples: Vec<(u64, u64, u64)> = (0..=60)
        .map(|i| {
            let t = now - (60 - i) * 60_000;
            let used = 600_000_000_000 + (i as f64 * 60_000.0 * growth_per_ms) as u64;
            (t, used, total)
        })
        .collect();
    let f = forecast_disk(&samples, now);
    assert_eq!(f.status, "estimated");
    assert!(f.have_secs >= FORECAST_MIN_SPAN_SECS);
    let current = samples.last().unwrap().1 as f64;
    let expected_days = (total as f64 - current) / (100_000_000.0 * 1440.0);
    let got = f.days_to_full.expect("eta");
    assert!(
        (got - expected_days).abs() <= expected_days * 0.2 + 0.02,
        "eta {got} vs expected {expected_days}"
    );
    let eta80 = f.days_to_80.expect("eta80");
    let eta90 = f.days_to_90.expect("eta90");
    assert!(eta80 <= eta90 && eta90 <= got);
    assert!(f.confidence_days > 0.0);
    assert!(f.slope_bytes_per_day > 0.0);

    // Flat disk never fills.
    let flat: Vec<(u64, u64, u64)> = (0..=60)
        .map(|i| (now - (60 - i) * 60_000, 500_000_000_000, total))
        .collect();
    let f = forecast_disk(&flat, now);
    assert_eq!(f.status, "never_full");
    assert!(f.days_to_full.is_none());

    // Missing directory errors rather than reporting zero.
    let dir = TempDir::new("dirs");
    let missing = dir.0.join("does-not-exist");
    assert!(scan_dir(&missing).is_err());
    let usage = dir_usage(&[missing.to_str().unwrap()]);
    assert_eq!(usage.len(), 1);
    assert!(usage[0].bytes.is_none());
    assert!(usage[0].error.is_some());

    // Empty existing dir reports zero with no error; files are measured.
    std::fs::write(dir.0.join("a.bin"), vec![0u8; 4096]).unwrap();
    let (bytes, files) = scan_dir(Path::new(&dir.0)).unwrap();
    assert_eq!((bytes, files), (4096, 1));

    // Live procfs collector returns real host values.
    let collector = sunrise_panel::host::HostCollector::default();
    let s = collector.collect("local", now);
    assert!(s.ram_total_bytes > 0);
    assert!(s.disk_total_bytes > 0);
    assert!(s.t_ms == now);
    assert!(current_rss_kib() > 0);
}

#[test]
fn e1a_server_doctor_timeline() {
    let dir = TempDir::new("doctor");
    let write = |name: &str, content: &[u8]| {
        std::fs::write(dir.0.join(name), content).unwrap();
    };
    write(
        "hs_err_pid1841.log",
        b"#\n# A fatal error has been detected by the Java Runtime Environment:\n#  SIGSEGV (0xb) at pc=0x0000\n#\n",
    );
    write(
        "oom.log",
        b"kernel: Out of memory: Killed process 2210 (java) total-vm:9.4G anon-rss:7.8G\n",
    );
    write(
        "watchdog.log",
        b"[Server thread/WARN]: Watchdog stalled main thread for 214ms\n",
    );
    write(
        "segfault.log",
        b"kernel: segfault at 0 ip 00007f sp 00007ff error 4 in libc.so\n",
    );
    write("corrupt.bin", b"\x00\x00\x00");
    write("unrecognized.txt", b"just some random notes\n");

    let now = sunrise_panel::store::now_ms();
    let hints = vec![
        TimelineHint {
            ts_ms: now,
            label: "backup started".into(),
            kind: "backup.create".into(),
        },
        TimelineHint {
            ts_ms: now.saturating_sub(6 * 3600 * 1000),
            label: "old deploy".into(),
            kind: "deploy.plugin".into(),
        },
    ];
    let incidents = scan_crash_dir(&dir.0, &hints);
    assert_eq!(
        incidents.len(),
        6,
        "every artifact must be represented, never silently dropped"
    );
    let find = |kind: IncidentKind| {
        incidents
            .iter()
            .find(|i| i.kind == kind)
            .expect("kind present")
    };
    let jvm = find(IncidentKind::JvmCrash);
    assert!(jvm.available);
    assert!(jvm.summary.contains("fatal error"));
    assert!(jvm.severity == "crit");
    let oom = find(IncidentKind::OomKill);
    assert!(oom.summary.contains("Killed process"));
    let wd = find(IncidentKind::PanicWatchdog);
    assert!(wd.correlations.iter().any(|c| c.contains("backup started")));
    let seg = find(IncidentKind::Segfault);
    assert!(seg.available);
    let unavailable: Vec<_> = incidents
        .iter()
        .filter(|i| i.kind == IncidentKind::Unavailable)
        .collect();
    assert_eq!(unavailable.len(), 2);
    assert!(
        unavailable
            .iter()
            .all(|i| !i.available && i.reason.is_some())
    );
    assert!(unavailable.iter().any(|i| i.artifact == "corrupt.bin"));
    assert!(unavailable.iter().any(|i| i.artifact == "unrecognized.txt"));
    assert!(incidents.iter().all(|i| !i.id.is_empty()));

    // Missing directory produces a visible unavailable card.
    let missing = dir.0.join("no-such-crash-dir");
    let incidents = scan_crash_dir(&missing, &[]);
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].kind, IncidentKind::Unavailable);
    assert!(!incidents[0].available);
}
