# sunrise-panel

> **Status:** `v0.2.3` — control plane for self-hosted Sunrise Minecraft networks: SSR/PWA panel, JSON API/SSE streams, SQLite WAL storage, RBAC/step-up mutations and `sunrise-server` alignment.

`sunrise-panel` is the zero-tax control plane for a self-hosted Sunrise Minecraft network: one pure-Rust
single binary serving server-rendered HTML (SSR), an installable mobile PWA shell, JSON APIs and SSE streams,
with embedded SQLite WAL storage. It never sits in the player data path: if the panel is down, gameplay,
plugin ticks, chat, economy and world saves are unaffected.

## Security & operational guarantees

- **Typed mutations only**: the generic HTTP surface is `GET`/`HEAD`; any other method/unknown action path fails
  closed with `405 read_only_mode` before authentication except the explicit, typed `POST` routes (console,
  lifecycle, config/files/backups/mods/datapacks/resource packs, panel actions and local auth/step-up).
- **Identity & authorization**: bearer tokens are issued only by the local CLI (256-bit random secret, SHA-256
  hash at rest, scoped roles and expiry), and Tailscale identity is resolved **exclusively** through the local
  tailscaled LocalAPI WhoIs Unix socket (`/localapi/v0/whois?addr=…`). Client-supplied `Tailscale-User-*` /
  `X-Forwarded-For` headers are never trusted. Loopback `--dev` grants a local dev identity. Mutating routes
  enforce RBAC scopes/permissions, same-origin CSRF checks and step-up tickets where required, and append to the
  hash-chained audit log.
- **No raw HTML/JS**: plugin `PanelDescriptor`/`PanelWidget` snapshots are validated against the closed
  9-variant widget enum and hard caps, then escaped server-side; control/ANSI/bidi characters are stripped.
  Over-cap, malformed or unknown-descriptor snapshots are quarantined and never partially rendered. The 17
  24 plugin snapshots including backups, moderation, watchtower, spark, tickets, webmap and anticheat (`POST /api/v1/servers/{server_id}/plugins/{plugin_id}/snapshot`) are
  ingested through bounded JSON validation (64 KiB cap, depth/string/array/key caps, duplicate-key rejection,
  typed per-plugin schemas, fail-closed schema versioning, secret-key rejection) and rendered read-only.
  No inline script/style, no CDN, CSP `default-src 'none'`, no `unsafe-inline`/`unsafe-eval`; the vendored
  `app.js` builds DOM only with `createElement`/`textContent`.
- **Embedded SQLite WAL**: tokens, plugin panel snapshots, hash-chained audit mirror, bounded console rings;
  8 MiB page cache. Metrics and host samples live in bounded in-memory rings (≤ 720 / 4320).
- **Resource ceiling**: single Rust binary, idle RSS well under `< 100 MiB` (measured ~16 MiB in the debug
  binary). `cargo test` includes `e1a_rss_idle_gate`, which spawns the compiled binary, exercises SSR/JSON/panics
  and asserts idle `VmRSS` p95 `< 100 MiB`.
- **Qt-free, Node-free, Docker-free, MariaDB-free**: no shell invocation anywhere (procfs/statvfs via `nix`
  safe APIs), `#![forbid(unsafe_code)]`.

## Screens (Web SSR + mobile PWA shell)

| Route | Purpose |
| --- | --- |
| `/` | **Flight Board**: status strip, KPIs, TPS/MSPT/RSS TimeSeries charts, Host & Disk Guardian with EWMA disk-full forecast (insufficient data until ≥30 min), Server Doctor incident cards, plugin panel summary |
| `/nodes/{node_id}` | Node detail: CPU/steal/RAM/swap/disk/inodes/NVMe util, per-directory breakdown (errors shown, never zero), forecast, doctor |
| `/servers` | Configured servers (from `panel.toml [[servers]]` even without `--fixtures`) or fixtures |
| `/servers/{server_id}` | Server overview: metrics, quick links, doctor, players |
| `/servers/{server_id}/console` | **Live Console** log tail (SSR + SSE) with audited `console_command` input, lifecycle controls and session/Origin/CSRF binding |
| `/servers/{server_id}/chunks` | **ChunkHeatmap** (table with text values, forced-chunk hatch + label, accessible) |
| `/servers/{server_id}/chunks/{cx}/{cz}` | **ChunkReport** breakdown reconciling with census totals |
| `/servers/{server_id}/players/{player_id}` | **Player 360** + read-only **InventoryGrid** (inventory, ender chest, armor, modded 256-slot, offline snapshot with evidence SHA; zero edit controls) |
| `/servers/{server_id}/panels`, `/panels`, `/panels/{panel_id}` | **Plugin Panels** viewer for `PanelDescriptor` snapshots (all 9 widget variants, validation status, quarantine diagnostics) |
| `/servers/{server_id}/plugins/{plugin_id}` | **Plugin Snapshot** viewer for bounded validated snapshots of the 24 snapshot-capable plugins (backups, moderation, tickets, anticheat, watchtower, webmap, spark and gameplay/social) |
| `/audit`, `/audit/{event_id}` | **Audit Log** hash-chained timeline (+ chain verification status) |
| `/plugins` | 43-plugin availability catalog with categories, install status and search/filter; `/api/v1/plugins/catalog` JSON + 1-click pinned `catalog.json` installer on `/servers/{id}/mods` with SHA-256 verification and mods-dir confinement |
| `/api/v1/*`, `/api/v1/stream`, `/api/v1/servers/{id}/logs/stream` | JSON APIs and SSE streams (global metrics every 1 s, per-server log tail, max 8 concurrent SSE sessions) |
| `/manifest.webmanifest`, `/sw.js`, `/static/*` | PWA shell only; service worker caches static assets, never API/authenticated data |

## Quick start

```bash
cargo build --release
./target/release/sunrise-panel serve --dev --fixtures --bind 127.0.0.1:8787 --data-dir ./data
# open http://127.0.0.1:8787/ (loopback dev identity)
```

Without `--fixtures`, configured `[[servers]]` from `panel.toml` are loaded into the panel; if none are
configured only the local host collector runs and empty states are shown honestly ("collecting", "no data",
"not installed"). `--dev` is required for loopback identity; otherwise use a scoped bearer token or Tailscale
LocalAPI WhoIs.

### CLI

```bash
sunrise-panel token issue --read-only --name viewer --data-dir ./data   # prints token once, stores SHA-256
sunrise-panel token issue --role admin --scope network --name ops --data-dir ./data
sunrise-panel token list --data-dir ./data
sunrise-panel token revoke --prefix <prefix> --data-dir ./data
sunrise-panel server add --config panel.toml --id smp-main --name "SMP Main" --dir /srv/sunrise
sunrise-panel doctor --config panel.toml                                # storage/chain/config diagnostics
sunrise-panel import-panel --file descriptor.json --data-dir ./data     # local-only descriptor ingestion
sunrise-panel alert test --config panel.toml                            # Discord webhook / ntfy test
sunrise-panel setup [--bind 127.0.0.1:8137] [--output DIR] [--offline-catalog DIR]
./target/debug/sunrise-setup                                           # standalone guided setup wizard
```

### Guided setup wizard (`sunrise-panel setup` / `sunrise-setup`)

A loopback-only (`127.0.0.1` / `[::1]`) five-step SSR + JSON wizard with no shell execution and
`#![forbid(unsafe_code)]`: (1) profile & mode, (2) pinned 43-plugin catalog + Datapacks/Resource Packs toggles,
(3) new world / validated map ZIP import / read-only Paper scan against the certified importers, (4)
configuration + `panel.toml`, (5) deterministic atomic provisioning with rollback (no overwrite): sectioned
`server.toml` (`[server]`, `[world]`, `[properties]`, `[engine]`) alongside lossless `server.properties`,
`panel.toml` pre-populated with a `[[servers]]` entry, quote-safe `start-sunrise.sh`/`.bat` invoking
`sunrise-server --dir "$DIR" run`, verified `.smod` staging into `sunrise-mods/` (`--offline-catalog DIR`
SHA-256 checked, or `--online` SSRF-pinned HTTPS) and a one-time scoped admin token provisioned into
`data/panel.sqlite` (hashed at rest, `0600` on Unix, bounded expiry). Every response sends strict
CSP/no-referrer/nosniff/frame-ancestors/no-store headers, POSTs require same-origin Origin/Referer + CSRF, and
sessions are 256-bit CSPRNG cookies (`HttpOnly; SameSite=Strict`) with bounded expiry invalidated on finish or
cancel. `server.toml` values never contain secrets from scans.

Bearer usage: `curl -H "Authorization: Bearer sr_live_<prefix>_<secret>" http://127.0.0.1:8787/api/v1/flight`.

### Configuration (`panel.toml`, optional)

Relative paths in `panel.toml` are resolved relative to the config file's parent directory (not the process
CWD). Configured `[[servers]]` entries are validated fail-closed at load: unique safe IDs (`[A-Za-z0-9_-]`),
canonical `dir`/`binary` inside allowed roots (`server_data_root`, `config_root`, `server_binary_allowlist`),
and symlink-free token files.

```toml
bind = "127.0.0.1:8787"
data_dir = "data"
dev_mode = false
tailscale_socket = "/var/run/tailscale/tailscaled.sock"
public_origin = "https://panel.example.ts.net"
tls_terminated = true                 # set when TLS is terminated by Tailscale Serve / ACME proxy
external_link_hosts = ["github.com"]  # allowlist for plugin external links (https only)
server_data_root = "."                # allowed root for server dirs/binaries
config_root = "."
stop_timeout_secs = 120               # graceful supervisor stop timeout (matches sunrise-server)
# alert_discord_webhook = "https://discord.com/api/webhooks/..."
# alert_ntfy_url = "https://ntfy.sh/sunrise-alerts"
# crash_dir = "/srv/sunrise/crash-reports"

[[servers]]
id = "smp-main"
name = "SMP Main"
dir = "/srv/sunrise/smp-main"
# binary = "/srv/sunrise/smp-main/sunrise-server"
# api_url = "http://127.0.0.1:8131"       # exact loopback origin only
# api_token_file = "/srv/sunrise/smp-main/.sunrise/api.json"  # 0600, no symlink
# port = 25565
```

The supervisor launches configured binaries with fixed argv `--dir <dir> run` (no shell) and waits up to
`stop_timeout_secs` (default 120 s) before killing. The optional loopback client talks only to the exact
`http://127.0.0.1:<port>` origin, never follows redirects, bounds responses and reads `.sunrise/api.json`
via canonical path with `0600` enforcement and redacted tokens.

Public/unspecified binds (`0.0.0.0`, public IPs) are refused by preflight unless `--insecure-bind` is passed
explicitly for local development; bind loopback behind Tailscale Serve or a tailnet address. HSTS is emitted
when `tls_terminated = true` or `public_origin = "https://"`.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check --target x86_64-pc-windows-gnu --lib --bins
```

Test coverage spans the route/auth/security suites, setup wizard, mods/datapacks/resource packs, catalog, process
supervisor, and `l1_prod_alignment` (non-fixture `[[servers]]`, invalid config fail-closed, `server add` CLI,
sectioned `server.toml`/`sunrise-mods`/`sunrise-server --dir ... run`, loopback proxy restrictions, symlink token
rejection and redaction).

License: PolyForm Shield 1.0.0 (see `LICENSE`). Required Notice: Copyright The Sunrise contributors.
