#![forbid(unsafe_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sunrise_panel::alerts::{AlertPayload, deliver_all};
use sunrise_panel::config::{Config, ServerConfig, validate_bind, validate_server_id};
use sunrise_panel::rbac::Role;
use sunrise_panel::routes;
use sunrise_panel::state::AppState;
use sunrise_panel::store::{Store, now_ms};
use sunrise_panel::wire;
use sunrise_panel::{VERSION, build_hash};

fn usage() -> &'static str {
    "sunrise-panel — control plane for Sunrise Minecraft networks

USAGE:
  sunrise-panel serve [--bind ADDR] [--data-dir DIR] [--dev] [--fixtures]
                      [--config FILE] [--tailscale-socket PATH] [--insecure-bind]
  sunrise-panel token issue --read-only --name NAME [--data-dir DIR] [--config FILE]
  sunrise-panel token issue --role ROLE --scope SCOPE [--ttl-hours N] [--name NAME]
                             [--data-dir DIR] [--config FILE]
  sunrise-panel token list [--data-dir DIR] [--config FILE]
  sunrise-panel token revoke ID [--data-dir DIR] [--config FILE]
  sunrise-panel alert test [--data-dir DIR] [--config FILE]
  sunrise-panel import-panel --file FILE [--data-dir DIR] [--config FILE]
  sunrise-panel doctor [--data-dir DIR] [--config FILE]
  sunrise-panel server add --config FILE --id ID --name NAME --dir DIR
                           [--binary PATH] [--api-url URL] [--api-token-file PATH]
                           [--port PORT]
  sunrise-panel setup [--bind 127.0.0.1:PORT] [--work-dir DIR] [--output DIR]
                      [--offline-catalog DIR] [--catalog FILE] [--offline]
  sunrise-panel version

Mutations are limited to typed authenticated, RBAC, CSRF and step-up checked routes.
Configured [[servers]] in panel.toml are loaded without --fixtures.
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

fn parse_cli_role(raw: &str) -> Option<Role> {
    match raw.trim() {
        "operator" => Some(Role::Admin),
        other => Role::parse(other),
    }
}

fn parse_cli_scope(raw: &str) -> Result<(&'static str, String), String> {
    let raw = raw.trim();
    if raw == "network" {
        return Ok(("network", String::new()));
    }
    let Some((kind, id)) = raw.split_once(':') else {
        return Err("invalid --scope; expected network|server:ID|node:ID".into());
    };
    let id = id.trim();
    if id.is_empty() || id.len() > 128 || id.chars().any(|c| c.is_control()) {
        return Err("invalid --scope identifier".into());
    }
    match kind {
        "server" => Ok(("server", id.to_string())),
        "node" => Ok(("node", id.to_string())),
        _ => Err("invalid --scope; expected network|server:ID|node:ID".into()),
    }
}

fn cli_scope_label(kind: &str, id: &str) -> String {
    if kind == "network" {
        "network".to_string()
    } else {
        format!("{kind}:{id}")
    }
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
        println!("sunrise-panel {VERSION} (build {})", build_hash());
        return Ok(());
    }
    // Allow --config to appear before or after the command.
    let pre_config = take_opt(&mut args, "--config");
    let mut cfg = match pre_config.as_deref() {
        Some(p) => Config::load(p)?,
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
                    let read_only = take_flag(&mut args, "--read-only");
                    let name = take_opt(&mut args, "--name");
                    let role_arg = take_opt(&mut args, "--role");
                    let scope_arg = take_opt(&mut args, "--scope");
                    let ttl_hours = take_opt(&mut args, "--ttl-hours");
                    ensure_no_extra(&args)?;
                    if read_only {
                        if role_arg.is_some() || scope_arg.is_some() || ttl_hours.is_some() {
                            return Err(
                                "--read-only cannot be combined with --role/--scope/--ttl-hours"
                                    .into(),
                            );
                        }
                        let name = name.ok_or("--name NAME is required")?;
                        let store = open_store(&cfg)?;
                        let (token, prefix) = store.issue_readonly_token(&name)?;
                        println!("issued read-only token prefix={prefix} name={name}");
                        println!("token (shown once): {token}");
                        println!(
                            "store: {} (hash at rest, 256-bit random secret)",
                            store.path()
                        );
                        return Ok(());
                    }
                    let role_str =
                        role_arg.ok_or("--role ROLE is required (or pass --read-only)")?;
                    let role = parse_cli_role(&role_str).ok_or(
                        "invalid --role; expected viewer|moderator|operator|admin (or helper|owner)",
                    )?;
                    let scope_raw =
                        scope_arg.ok_or("--scope network|server:ID|node:ID is required")?;
                    let (scope_kind, scope_id) = parse_cli_scope(&scope_raw)?;
                    let name = name.unwrap_or_else(|| format!("cli-{}", role.as_str()));
                    let hours: u64 = match ttl_hours {
                        Some(raw) => raw
                            .parse()
                            .map_err(|_| "--ttl-hours must be a positive integer".to_string())?,
                        None => 24,
                    };
                    if hours == 0 || hours > 24 * 365 {
                        return Err("--ttl-hours must be between 1 and 8760".into());
                    }
                    let now = now_ms();
                    let expires_at_ms =
                        now.saturating_add(hours.saturating_mul(3600).saturating_mul(1000));
                    let store = open_store(&cfg)?;
                    let (token, prefix) = store.issue_scoped_token(
                        &name,
                        role.as_str(),
                        scope_kind,
                        &scope_id,
                        hours.saturating_mul(3600),
                    )?;
                    let scope_label = cli_scope_label(scope_kind, &scope_id);
                    store.append_audit(
                        "cli",
                        "token.issue",
                        &format!("scoped token issued prefix={prefix} role={} scope={scope_label}", role.as_str()),
                        Some(&format!("token:{prefix}")),
                        None,
                        None,
                        &format!(
                            "{{\"prefix\":\"{prefix}\",\"name\":\"{}\",\"role\":\"{}\",\"scope\":\"{}\",\"expires_at_ms\":{expires_at_ms}}}",
                            name.replace('"', ""),
                            role.as_str(),
                            scope_label.replace('"', ""),
                        ),
                    );
                    println!(
                        "issued scoped token prefix={prefix} name={name} role={} scope={scope_label} expires_at_ms={expires_at_ms}",
                        role.as_str()
                    );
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
                    for t in store.list_scoped_tokens() {
                        println!(
                            "prefix={} name={} role={} scope={} expires_at_ms={} revoked={}",
                            t.prefix,
                            t.name,
                            t.role,
                            cli_scope_label(&t.scope_kind, &t.scope_id),
                            t.expires_at_ms,
                            t.revoked
                        );
                    }
                    for t in store.list_tokens() {
                        println!(
                            "prefix={} name={} role=viewer scope=network expires_at_ms=0 revoked=false read_only={}",
                            t.prefix, t.name, t.read_only
                        );
                    }
                    Ok(())
                }
                "revoke" => {
                    let id = match take_opt(&mut args, "--prefix") {
                        Some(v) => v,
                        None if !args.is_empty() && !args[0].starts_with("--") => args.remove(0),
                        None => return Err("token ID is required: token revoke <id>".into()),
                    };
                    ensure_no_extra(&args)?;
                    let store = open_store(&cfg)?;
                    let scoped = store.revoke_scoped_token(&id);
                    let legacy = if scoped {
                        false
                    } else {
                        store.revoke_token(&id)
                    };
                    if scoped || legacy {
                        store.append_audit(
                            "cli",
                            "token.revoke",
                            &format!("token revoked prefix={id}"),
                            Some(&format!("token:{id}")),
                            None,
                            None,
                            &format!(
                                "{{\"prefix\":\"{}\",\"revoked\":true}}",
                                id.replace('"', "")
                            ),
                        );
                        println!("revoked token prefix={id}");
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
                body: "Test notification from sunrise-panel. No secrets are included.".into(),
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
        "server" => {
            if args.is_empty() {
                return Err("server subcommand required: add".into());
            }
            let sub = args.remove(0);
            match sub.as_str() {
                "add" => {
                    let id = take_opt(&mut args, "--id").ok_or("--id ID is required")?;
                    let name = take_opt(&mut args, "--name").ok_or("--name NAME is required")?;
                    let dir = take_opt(&mut args, "--dir").ok_or("--dir DIR is required")?;
                    let binary = take_opt(&mut args, "--binary");
                    let api_url = take_opt(&mut args, "--api-url");
                    let api_token_file = take_opt(&mut args, "--api-token-file");
                    let port = match take_opt(&mut args, "--port") {
                        Some(raw) => Some(
                            raw.parse::<u16>()
                                .map_err(|_| "--port must be 1..=65535".to_string())?,
                        ),
                        None => None,
                    };
                    ensure_no_extra(&args)?;
                    cli_server_add(
                        pre_config.as_deref(),
                        ServerConfig {
                            id,
                            name,
                            dir,
                            binary,
                            api_url,
                            api_token_file,
                            port,
                        },
                    )?;
                    Ok(())
                }
                other => Err(format!("unknown server subcommand {other}")),
            }
        }
        "doctor" => {
            apply_common(&mut args, &mut cfg);
            ensure_no_extra(&args)?;
            let store = open_store(&cfg)?;
            let tokens = store.list_tokens().len();
            let snaps = store.list_snapshots().len();
            let chain = store.verify_audit_chain();
            println!("sunrise-panel {VERSION} doctor (build {})", build_hash());
            println!("data dir: {}", cfg.data_dir);
            println!("storage: {} (SQLite WAL, page cache 8 MiB)", store.path());
            println!("tokens: {tokens}");
            println!("panel snapshots: {snaps}");
            match chain {
                Ok(n) => println!("audit chain: ok ({n} events verified)"),
                Err(e) => println!("audit chain: BROKEN ({e})"),
            }
            println!("route inventory entries: {}", routes::ROUTE_TABLE.len());
            println!(
                "bind: {} (dev_mode={}, fixtures={})",
                cfg.bind, cfg.dev_mode, cfg.fixtures
            );
            println!("configured servers: {}", cfg.servers.len());
            cfg.validate_servers()?;
            for server in &cfg.servers {
                let binary = server
                    .binary
                    .as_deref()
                    .map(|b| format!("binary={b}"))
                    .unwrap_or_else(|| "binary=auto".into());
                let api = server
                    .api_url
                    .as_deref()
                    .map(|u| format!(" api_url={u}"))
                    .unwrap_or_default();
                let token = server
                    .api_token_file
                    .as_deref()
                    .map(|t| format!(" api_token_file={t}"))
                    .unwrap_or_default();
                println!(
                    "server {}: ok name={} dir={} {binary}{api}{token}",
                    server.id, server.name, server.dir
                );
            }
            Ok(())
        }
        other => Err(format!("unknown command {other}; see sunrise-panel --help")),
    }
}

fn cli_server_add(config_path: Option<&str>, entry: ServerConfig) -> Result<(), String> {
    let config_path = config_path.ok_or("--config FILE is required for server add")?;
    validate_server_id(&entry.id)?;
    let name = entry.name.trim().to_string();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err("--name must be 1..=128 printable characters".into());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let resolve_cli_path = |raw: &str| -> Result<String, String> {
        let p = std::path::Path::new(raw);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        };
        let canon = std::fs::canonicalize(&abs)
            .map_err(|e| format!("path {} not accessible: {e}", abs.display()))?;
        Ok(canon.to_string_lossy().into_owned())
    };
    let dir = resolve_cli_path(&entry.dir)?;
    let binary = match entry.binary.as_deref() {
        Some(raw) => Some(resolve_cli_path(raw)?),
        None => None,
    };
    let api_token_file = match entry.api_token_file.as_deref() {
        Some(raw) => Some(resolve_cli_path(raw)?),
        None => None,
    };
    if let Some(port) = entry.port
        && port == 0
    {
        return Err("--port must be 1..=65535".into());
    }
    let raw = match std::fs::read_to_string(config_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read config {config_path}: {e}")),
    };
    let mut doc: toml::Value = if raw.trim().is_empty() {
        toml::Value::Table(toml::map::Map::new())
    } else {
        toml::from_str(&raw).map_err(|e| format!("parse config {config_path}: {e}"))?
    };
    let table = doc
        .as_table_mut()
        .ok_or("panel config root must be a TOML table")?;
    if !table.contains_key("servers") {
        table.insert("servers".into(), toml::Value::Array(Vec::new()));
    }
    let servers = table
        .get_mut("servers")
        .and_then(toml::Value::as_array_mut)
        .ok_or("panel config [[servers]] must be an array of tables")?;
    if servers.iter().any(|v| {
        v.get("id")
            .and_then(toml::Value::as_str)
            .is_some_and(|id| id == entry.id)
    }) {
        return Err(format!("server id {:?} already exists", entry.id));
    }
    let added_id = entry.id.clone();
    let new_entry = ServerConfig {
        id: entry.id,
        name,
        dir,
        binary,
        api_url: entry.api_url,
        api_token_file,
        port: entry.port,
    };
    let value =
        toml::Value::try_from(&new_entry).map_err(|e| format!("serialize server entry: {e}"))?;
    servers.push(value);
    let rendered =
        toml::to_string(&doc).map_err(|e| format!("serialize config {config_path}: {e}"))?;
    let mut parsed: Config =
        toml::from_str(&rendered).map_err(|e| format!("validate config {config_path}: {e}"))?;
    parsed.resolve_for_config_path(config_path);
    parsed
        .validate()
        .map_err(|e| format!("validate config {config_path}: {e}"))?;

    let path = std::path::Path::new(config_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("create config dir: {e}"))?;
    let tmp = parent.join(format!(
        ".panel.toml.tmp-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::write(&tmp, rendered).map_err(|e| format!("write temp config: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
            .filter(|m| *m != 0)
            .unwrap_or(0o600);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod temp config: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("rename config: {e}"))?;
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    println!("added server id={added_id} to {config_path}");
    Ok(())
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
            "sunrise-panel {VERSION} listening on http://{local} (dev_mode={}, fixtures={}, servers={})",
            state.cfg.dev_mode,
            state.cfg.fixtures,
            state.cfg.servers.len()
        );
        let _ = std::io::stdout().flush();
        let shutdown = async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                match signal(SignalKind::terminate()) {
                    Ok(mut term) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {},
                            _ = term.recv() => {},
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        };
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await;
        ticker.abort();
        state.supervisor.refresh_all();
        state.supervisor.shutdown_all();
        result.map_err(|e| format!("serve: {e}"))
    })
}
