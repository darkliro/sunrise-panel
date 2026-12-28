use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn vm_rss_kib(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("proc status");
    for line in status.lines() {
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

fn http_get(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf)
}

#[test]
fn e1a_rss_idle_gate() {
    let bin = env!("CARGO_BIN_EXE_sunrise-panel");
    let port = free_port();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let data_dir =
        std::env::temp_dir().join(format!("sunrise-rss-gate-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&data_dir).unwrap();

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--dev",
            "--fixtures",
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sunrise-panel");
    let pid = child.id();

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        line.clear();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 {
            break;
        }
        if line.contains("listening on http://") {
            break;
        }
    }
    assert!(
        line.contains("listening on http://127.0.0.1"),
        "server did not announce listener: {line:?}"
    );

    // Warm up: hit representative SSR, JSON API and panel routes.
    for path in [
        "/",
        "/healthz",
        "/api/v1/flight",
        "/panels/spark.tps",
        "/servers/smp-main/chunks",
        "/servers/smp-main/console",
    ] {
        let resp = http_get(port, path).expect("request succeeded");
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "GET {path} failed: {}",
            &resp[..resp.len().min(120)]
        );
    }

    // Sample VmRSS while idle (no active SSE clients) across a short window.
    std::thread::sleep(Duration::from_millis(800));
    let mut samples = Vec::new();
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(250));
        let kib = vm_rss_kib(pid);
        assert!(kib > 0, "VmRSS not readable");
        samples.push(kib);
    }
    samples.sort_unstable();
    let p95 = samples[samples.len() - 1];
    let median = samples[samples.len() / 2];
    let limit_kib = 100 * 1024;
    eprintln!(
        "e1a_rss_idle_gate: pid={pid} samples_kib={samples:?} median={median} KiB p95={p95} KiB limit={limit_kib} KiB"
    );
    assert!(
        p95 < limit_kib,
        "idle RSS p95 {p95} KiB exceeds 100 MiB gate ({limit_kib} KiB)"
    );

    // Route with no auth fails closed, still small.
    let post = {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            s,
            "POST /api/v1/anything HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    assert!(
        post.starts_with("HTTP/1.1 405"),
        "mutation must fail closed: {post}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&data_dir);
}
