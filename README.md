# sunrise-panel

> **Status:** `v0.1.1` — **E1a–E1f** observability/control-plane spine with **Track F** `.smod`, Datapacks & Resource Packs managers, fail-closed RBAC, `12.5 MiB` idle RSS, security-audited.

`sunrise-panel` is the zero-tax control plane for a self-hosted Sunrise Minecraft network: one pure-Rust
single binary serving server-rendered HTML (SSR), an installable mobile PWA shell, JSON APIs and SSE streams,
with embedded SQLite WAL storage. It never sits in the player data path: if the panel is down, gameplay,
plugin ticks, chat, economy and world saves are unaffected.

## E1a guarantees

- **100% read-only**: every route is `GET`/`HEAD`; `POST`, `PUT`, `PATCH`, `DELETE` (and any other method)
  fail closed with `405` + `Retry-After`-free JSON `{"code":"read_only_mode"}` before authentication, even on
  unknown paths. There are no login POST routes, no action endpoints, and no file writes from HTTP.
- **Identity**: read-only bearer tokens issued only by the local CLI (256-bit random secret, SHA-256 hash at
  rest), and Tailscale identity resolved **exclusively through the local tailscaled LocalAPI WhoIs** Unix
  socket (`/localapi/v0/whois?addr=…`). Client-supplied `Tailscale-User-*` / `X-Forwarded-For` headers are
  never trusted. Loopback `--dev` mode grants a local read-only dev identity.
- **No raw HTML/JS**: plugin `PanelDescriptor`/`PanelWidget` snapshots are validated against the closed
  9-variant widget enum and hard caps, then escaped server-side; control/ANSI/bidi characters are stripped.
  Over-cap, malformed or unknown-descriptor snapshots are quarantined behind a host diagnostic card and
  never partially rendered. No inline script/style, no CDN, CSP `default-src 'none'` and no
  `unsafe-inline`/`unsafe-eval`; the vendored `app.js` builds DOM only with `createElement`/`textContent`.
- **Embedded SQLite WAL**: tokens, plugin panel snapshots, hash-chained audit mirror, bounded 2000-line
  console rings; 8 MiB page cache. Metrics and host samples live in bounded in-memory rings (≤ 720 / 4320).
- **Resource ceiling**: single Rust binary, idle RSS well under the `< 100 MiB` E1a gate (measured ~16 MiB in
  the debug binary, lower in release). `cargo test` includes `e1a_rss_idle_gate`, which spawns the compiled
  binary, exercises SSR/JSON/panics and asserts idle `VmRSS` p95 `< 100 MiB`.
- **Qt-free, Node-free, Docker-free, MariaDB-free**: no shell invocation anywhere (procfs/statvfs via `nix`
  safe APIs), `#![forbid(unsafe_code)]`.

## Screens (Web SSR + mobile PWA shell)

| Route | Purpose |
| --- | --- |
| `/` | **Flight Board**: status strip, KPIs, TPS/MSPT/RSS TimeSeries charts, Host & Disk Guardian with EWMA disk-full forecast (insufficient data until ≥30 min), Server Doctor incident cards, plugin panel summary |
| `/nodes/{node_id}` | Node detail: CPU/steal/RAM/swap/disk/inodes/NVMe util, per-directory breakdown (errors shown, never zero), forecast, doctor |
| `/servers/{server_id}` | Server overview: metrics, quick links, doctor, players |
| `/servers/{server_id}/console` | **Live Console** log tail (SSR + SSE) with audited `console_command` input, lifecycle controls and session/Origin/CSRF binding |
| `/servers/{server_id}/chunks` | **ChunkHeatmap** (table with text values, forced-chunk hatch + label, accessible) |
| `/servers/{server_id}/chunks/{cx}/{cz}` | **ChunkReport** breakdown reconciling with census totals |
| `/servers/{server_id}/players/{player_id}` | **Player 360** + read-only **InventoryGrid** (inventory, ender chest, armor, modded 256-slot, offline snapshot with evidence SHA; zero edit controls) |
| `/servers/{server_id}/panels`, `/panels`, `/panels/{panel_id}` | **Plugin Panels** viewer for `PanelDescriptor` snapshots (all 9 widget variants, validation status, quarantine diagnostics) |
| `/audit`, `/audit/{event_id}` | **Audit Log** hash-chained timeline (+ chain verification status) |
| `/plugins` | 23-plugin read-only availability catalog |
| `/api/v1/*`, `/api/v1/stream`, `/api/v1/servers/{id}/logs/stream` | JSON APIs and SSE streams (global metrics every 1 s, per-server log tail, max 8 concurrent SSE sessions) |
| `/manifest.webmanifest`, `/sw.js`, `/static/*` | PWA shell only; service worker caches static assets, never API/authenticated data |

## Quick start

```bash
cargo build --release
./target/release/sunrise-panel serve --dev --fixtures --bind 127.0.0.1:8787 --data-dir ./data
# open http://127.0.0.1:8787/ (loopback dev read-only identity)
```

Without `--fixtures`, only the local host collector runs and empty states are shown honestly ("collecting",
"no data", "not installed"). `--dev` is required for loopback identity; otherwise use a read-only token or
Tailscale LocalAPI WhoIs.

### CLI

```bash
sunrise-panel token issue --read-only --name viewer --data-dir ./data   # prints token once, stores SHA-256
sunrise-panel token list --data-dir ./data
sunrise-panel token revoke --prefix <prefix> --data-dir ./data
sunrise-panel import-panel --file descriptor.json --data-dir ./data     # local-only descriptor ingestion
sunrise-panel alert test --config panel.toml                            # Discord webhook / ntfy test
sunrise-panel doctor --data-dir ./data                                  # storage/chain/route diagnostics
sunrise-panel setup [--bind 127.0.0.1:8137] [--output DIR] [--offline-catalog DIR]
./target/debug/sunrise-setup                                           # standalone guided setup wizard
```

### Guided setup wizard (`sunrise-panel setup` / `sunrise-setup`)

A loopback-only (`127.0.0.1` / `[::1]`) five-step SSR + JSON wizard with no shell execution and
`#![forbid(unsafe_code)]`: (1) profile & mode, (2) pinned 23-plugin catalog + Datapacks/Resource Packs toggles,
(3) new world / validated map ZIP import / read-only Paper scan against the 6 certified importers, (4)
configuration + `panel.toml`, (5) deterministic atomic provisioning with rollback (no overwrite), lossless
`server.properties`, quote-safe `start-sunrise.sh`/`.bat`, verified `.smod` staging (`--offline-catalog DIR`
SHA-256 checked, or `--online` SSRF-pinned HTTPS) and a one-time scoped admin token provisioned into `data/panel.sqlite`
(hashed at rest, `0600` on Unix, bounded expiry). Every response sends strict CSP/no-referrer/nosniff/frame-ancestors/no-store headers, POSTs require
same-origin Origin/Referer + CSRF, and sessions are 256-bit CSPRNG cookies (`HttpOnly; SameSite=Strict`)
with bounded expiry invalidated on finish or cancel. `rcon.password` is always redacted in previews/scans.

Bearer usage: `curl -H "Authorization: Bearer sr_ro_<prefix>_<secret>" http://127.0.0.1:8787/api/v1/flight`.

### Configuration (`panel.toml`, optional)

```toml
bind = "127.0.0.1:8787"
data_dir = "data"
dev_mode = false
tailscale_socket = "/var/run/tailscale/tailscaled.sock"
public_origin = "https://panel.example.ts.net"
tls_terminated = true                 # set when TLS is terminated by Tailscale Serve / ACME proxy
external_link_hosts = ["github.com"]  # allowlist for plugin external links (https only)
alert_discord_webhook = "https://discord.com/api/webhooks/..."  # optional, config-file only
alert_ntfy_url = "https://ntfy.sh/sunrise-alerts"              # optional, config-file only
# crash_dir = "/srv/sunrise/crash-reports"
```

Public/unspecified binds (`0.0.0.0`, public IPs) are refused by preflight unless `--insecure-bind` is passed
explicitly for local development; bind loopback behind Tailscale Serve or a tailnet address. HSTS is emitted
when `tls_terminated = true` or `public_origin` is `https://`.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Test coverage (16 tests: 14 integration tests + 2 unit tests):

- `e1a_route_inventory_read_only` — route inventory is GET/HEAD only; every POST/PUT/PATCH/DELETE on
  representative paths and unknown action paths returns `405 read_only_mode` with `Allow: GET, HEAD`;
  security headers and strict CSP.
- `e1a_tailscale_whois_only_never_client_header`, `e1a_tailscale_localapi_whois_resolves_identity`,
  `e1a_bearer_readonly_token_authenticates`, `e1a_token_issuance_hashed_at_rest_and_read_only`,
  `e1a_whois_json_parsing` — fake tailscaled Unix socket LocalAPI, spoofed header rejection, token hashing.
- `e1a_widget_caps_fail_closed`, `e1a_no_raw_html_js_xss`, `e1a_chunk_heatmap_report`,
  `e1a_ssr_sse_render` — cap validation, XSS/ANSI/bidi escaping, quarantine, offline inventory read-only,
  chunk totals reconciliation, SSR + live SSE streams.
- `e1a_host_disk_guardian_forecast`, `e1a_server_doctor_timeline` — forecast insufficient-data/ETA/never-full,
  directory error reporting (never zero), JVM hs_err/OOM/watchdog/segfault parsing, corrupt artifacts flagged
  unavailable, timeline correlation.
- `e1a_rss_idle_gate` — spawns the compiled binary, warms up SSR/API routes, samples `/proc/<pid>/status`
  `VmRSS`, asserts p95 `< 100 MiB`.

## Deliberately out of E1a scope

Mutations, actions, passkeys/TOTP login, RBAC/step-up, file manager, backups/cron, proxy control, rolling
restarts, reports/anti-cheat/economy cases, live node-agent mTLS ingestion and ACME/TLS listener management
arrive in later slices (E1b+). The `PanelDescriptor` wire contract already models `actions` so snapshots with
declared actions are accepted as display metadata only — **no action execution path exists**.

License: PolyForm Shield 1.0.0 (see `LICENSE`). Required Notice: Copyright The Sunrise contributors.
