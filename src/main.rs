#![forbid(unsafe_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sunrise_panel::alerts::{AlertPayload, deliver_all};
use sunrise_panel::config::{Config, validate_bind};
use sunrise_panel::routes;
use sunrise_panel::state::AppState;
use sunrise_panel::store::{Store, now_ms};
use sunrise_panel::wire;
use sunrise_panel::{VERSION, build_hash};

fn usage() -> &'static str {
    "sunrise-panel — read-only control plane for Sunrise Minecraft networks (E1a)

USAGE:
  sunrise-panel serve [--bind ADDR] [--data-dir DIR] [--dev] [--fixtures]
                      [--config FILE] [--tailscale-socket PATH] [--insecure-bind]
  sunrise-panel token issue --read-only --name NAME [--data-dir DIR] [--config FILE]
  sunrise-panel token list [--data-dir DIR] [--config FILE]
  sunrise-panel token revoke --prefix PREFIX [--data-dir DIR] [--config FILE]
  sunrise-panel alert test [--data-dir DIR] [--config FILE]
  sunrise-panel import-panel --file FILE [--data-dir DIR] [--config FILE]
  sunrise-panel doctor [--data-dir DIR] [--config FILE]
  sunrise-panel setup [--bind 127.0.0.1:PORT] [--work-dir DIR] [--output DIR]
                      [--offline-catalog DIR] [--catalog FILE] [--online]
  sunrise-panel version

All HTTP routes are GET/HEAD only; every POST/PUT/PATCH/DELETE fails closed.
"
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match run(raw) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn take_opt(args: &mut Vec<String>, flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    if pos + 1 >= args.len() {
        return None;
    }
    let val = args.remove(pos + 1);
    args.remove(pos);
    Some(val)
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        true
    } else {
        false
    }
}

fn apply_common(args: &mut Vec<String>, cfg: &mut Config) {
    if let Some(v) = take_opt(args, "--data-dir") {
        cfg.data_dir = v;
    }
    if let Some(v) = take_opt(args, "--bind") {
        cfg.bind = v;
    }
    if let Some(v) = take_opt(args, "--tailscale-socket") {
        cfg.tailscale_socket = v;
    }
    if let Some(v) = take_opt(args, "--public-origin") {
        cfg.public_origin = v;
    }
    if let Some(v) = take_opt(args, "--crash-dir") {
        cfg.crash_dir = Some(v);
    }
}

fn ensure_no_extra(args: &[String]) -> Result<(), String> {
    if let Some(extra) = args.first() {
        return Err(format!(
            "unexpected argument {extra}; see sunrise-panel --help"
        ));
    }
    Ok(())
}

fn open_store(cfg: &Config) -> Result<Store, String> {
    Store::open(&std::path::Path::new(&cfg.data_dir).join("panel.sqlite"))
}

fn run(raw: Vec<String>) -> Result<(), String> {
    if raw.first().map(String::as_str) == Some("setup") {
        return sunrise_panel::setup_wizard::run_setup_cli(raw[1..].to_vec());
    }
    if raw.is_empty() || raw.iter().any(|a| a == "--help" || a == "-h") {
        print!("{}", usage());
        return Ok(());
    }
    let mut args = raw;
    if args[0] == "version" || args[0] == "--version" || args[0] == "-V" {
        println!(
            "sunrise-panel {VERSION} (read-only E1a, build {})",
            build_hash()
        );
        return Ok(());
    }
    // Allow --config to appear before or after the command.
    let pre_config = take_opt(&mut args, "--config");
    let mut cfg = match pre_config {
        Some(p) => Config::load(&p)?,
        None if std::path::Path::new("panel.toml").exists() => Config::load("panel.toml")?,
        None => Config::default(),
    };

    let cmd = args.remove(0);
    match cmd.as_str() {
        "serve" => {
            apply_common(&mut args, &mut cfg);
            if take_flag(&mut args, "--dev") {
                cfg.dev_mode = true;
            }
            if take_flag(&mut args, "--fixtures") {
                cfg.fixtures = true;
            }
            if take_flag(&mut args, "--tls-terminated") {
                cfg.tls_terminated = true;
            }
            if take_flag(&mut args, "--insecure-bind") {
                cfg.insecure_bind = true;
            }
            ensure_no_extra(&args)?;
            let bind_addr = validate_bind(&cfg.bind, cfg.insecure_bind)?;
            let hash = build_hash();
            let state = AppState::new(cfg, &hash)?;
            serve(state, bind_addr)
        }
        "token" => {
            apply_common(&mut args, &mut cfg);
            if args.is_empty() {
                return Err("token subcommand required: issue | list | revoke".into());
            }
            let sub = args.remove(0);
            match sub.as_str() {
                "issue" => {
                    if !take_flag(&mut args, "--read-only") {
                        return Err("E1a only permits read-only tokens: pass --read-only".into());
                    }
                    let name = take_opt(&mut args, "--name").ok_or("--name NAME is required")?;
                    ensure_no_extra(&args)?;
                    let store = open_store(&cfg)?;
                    let (token, prefix) = store.issue_readonly_token(&name)?;
                    println!("issued read-only token prefix={prefix} name={name}");
                    println!("token (shown once): {token}");
                    println!(
                        "store: {} (hash at rest, 256-bit random secret)",
                        store.path()
                    );
                    Ok(())
                }
                "list" => {
                    ensure_no_extra(&args)?;
                    let store = open_store(&cfg)?;
                    for t in store.list_tokens() {
                        println!(
                            "prefix={} name={} read_only={} created_at_ms={}",
                            t.prefix, t.name, t.read_only, t.created_at_ms
                        );
                    }
                    Ok(())
                }
                "revoke" => {
                    let prefix =
                        take_opt(&mut args, "--prefix").ok_or("--prefix PREFIX is required")?;
                    ensure_no_extra(&args)?;
                    let store = open_store(&cfg)?;
                    if store.revoke_token(&prefix) {
                        println!("revoked token prefix={prefix}");
                        Ok(())
                    } else {
                        Err("token prefix not found".into())
                    }
                }
                other => Err(format!("unknown token subcommand {other}")),
            }
        }
        "alert" => {
            apply_common(&mut args, &mut cfg);
            if args.is_empty() || args[0] != "test" {
                return Err("usage: sunrise-panel alert test".into());
            }
            args.remove(0);
            ensure_no_extra(&args)?;
            let payload = AlertPayload {
                title: "Sunrise panel alert test".into(),
                body:
                    "Test notification from sunrise-panel (read-only E1a). No secrets are included."
                        .into(),
                severity: "warn".into(),
                source: "sunrise-panel alert test".into(),
                ts_ms: now_ms(),
            };
            if cfg.alert_discord_webhook.is_none() && cfg.alert_ntfy_url.is_none() {
                println!(
                    "no alert targets configured in panel.toml / config (discord webhook, ntfy url)"
                );
                return Ok(());
            }
            let states = deliver_all(&cfg, &payload);
            for s in states {
                println!(
                    "destination={} health={} failures={} next_attempt_ms={} error={}",
                    s.destination,
                    s.health,
                    s.consecutive_failures,
                    s.next_attempt_ms,
                    s.last_error.unwrap_or_else(|| "none".into())
                );
            }
            Ok(())
        }
        "import-panel" => {
            apply_common(&mut args, &mut cfg);
            let file = take_opt(&mut args, "--file").ok_or("--file FILE is required")?;
            ensure_no_extra(&args)?;
            let raw_json =
                std::fs::read_to_string(&file).map_err(|e| format!("read {file}: {e}"))?;
            if raw_json.len() > 1024 * 1024 {
                return Err("panel snapshot exceeds 1 MiB cap; rejected".into());
            }
            let desc: wire::PanelDescriptor = serde_json::from_str(&raw_json)
                .map_err(|e| format!("descriptor parse rejected: {e}"))?;
            wire::validate_descriptor(&desc, &cfg.external_link_hosts)
                .map_err(|e| format!("descriptor validation rejected: {e}"))?;
            let (node_id, server_id) = match &desc.scope {
                wire::ScopeRef::Node { node_id } => (Some(node_id.clone()), None),
                wire::ScopeRef::Server { server_id } => (None, Some(server_id.clone())),
                _ => (None, None),
            };
            let store = open_store(&cfg)?;
            store.upsert_snapshot(
                &desc.panel_id,
                &desc.plugin_id,
                node_id.as_deref(),
                server_id.as_deref(),
                &raw_json,
            )?;
            println!(
                "imported panel {} (plugin {}, rev {}) from {}",
                desc.panel_id, desc.plugin_id, desc.revision, file
            );
            Ok(())
        }
        "doctor" => {
            apply_common(&mut args, &mut cfg);
            ensure_no_extra(&args)?;
            let store = open_store(&cfg)?;
            let tokens = store.list_tokens().len();
            let snaps = store.list_snapshots().len();
            let chain = store.verify_audit_chain();
            println!(
                "sunrise-panel {VERSION} read-only doctor (build {})",
                build_hash()
            );
            println!("data dir: {}", cfg.data_dir);
            println!("storage: {} (SQLite WAL, page cache 8 MiB)", store.path());
            println!("read-only tokens: {tokens}");
            println!("panel snapshots: {snaps}");
            match chain {
                Ok(n) => println!("audit chain: ok ({n} events verified)"),
                Err(e) => println!("audit chain: BROKEN ({e})"),
            }
            println!(
                "routes: {} GET-only entries; mutating methods: 0",
                routes::ROUTE_TABLE.len()
            );
            println!(
                "bind: {} (dev_mode={}, fixtures={})",
                cfg.bind, cfg.dev_mode, cfg.fixtures
            );
            Ok(())
        }
        other => Err(format!("unknown command {other}; see sunrise-panel --help")),
    }
}

fn serve(state: Arc<AppState>, bind_addr: SocketAddr) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let local = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;
        state.background_tick();
        let tick_state = state.clone();
        let ticker = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                tick_state.background_tick();
            }
        });
        let router = routes::app(state.clone());
        println!(
            "sunrise-panel {VERSION} listening on http://{local} (strictly read-only E1a, dev_mode={}, fixtures={})",
            state.cfg.dev_mode, state.cfg.fixtures
        );
        let _ = std::io::stdout().flush();
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await;
        ticker.abort();
        result.map_err(|e| format!("serve: {e}"))
    })
}
