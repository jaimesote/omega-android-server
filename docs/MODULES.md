# Modules & CLI Reference

## 1. Web Panels, Services & Daemons

| ID | Default Port | Proxy Route / Origin | Description |
| :--- | :---: | :--- | :--- |
| `hub` | `8443` | `/` | Single TLS 1.2/1.3 HTTPS entrypoint (`caddy` v2 or built-in `python_tls`), Hub SSO v2 dashboard, and local static assets. |
| `services` | `8080` | `/services/` | Live service lifecycle (`start`/`stop`/`restart`), port & RSS telemetry, protected core guards, and Hub SSO login/logout endpoints. |
| `monitor` | `8090` | `/monitor/` | Honest real-time CPU, RAM, storage, battery (including Termux:API voltage), and thermal telemetry (`Not available` / `No disponible` when blocked by OS/SELinux). |
| `hosts` | `8085` | `/hosts/` | Multi-host LAN registry (`hosts.json`, RFC1918 only), separate create (`POST`, unique slugs, `409` on duplicate ID) and edit (`PUT /api/hosts/<id>`), non-root TCP/ICMP probes, and stdlib UDP Wake-on-LAN. |
| `netwatch` | `8097` | `/netwatch/` | RFC1918 neighbor discovery (`ip neigh` / `/proc/net/arp`), trusted device labeling, and unknown MAC alerts. **Note:** Limited on Android 11+ without root because SELinux blocks `NETLINK_ROUTE` and `/proc/net/arp` (degrades honestly with `available: false`). |
| `speedtest` | `8099` | `/speedtest/` | Offline-capable private LAN/VPN latency, jitter, download, and upload benchmark (up to 16 MiB) with persistent history and inline SVG sparkline. |
| `wireguard` | `8086` | `/wireguard/` | Separates safe default `profile_only` mode (X25519 keys via `wg` or `openssl`, `.conf`, offline local SVG QR, expiring guest peers) from opt-in `local_interface` mode (`wg set` reconciliation with per-peer `sync_state` and error tracking). |
| `ambient` | `8098` | `/ambient/` | Chunked progressive browser streaming with RFC 7233 `Range` (`206`/`416`, `HEAD`) across both backend and `python_tls`/Caddy proxies, plus optional server speaker playback (`mpv`, `ffplay`, or `termux-media-player`). |
| `adguard` *(opt-in)* | `8444` (HTTPS) / `3000` (loopback) | `https://adguard.omega.local:8444/` | Non-destructive `AdGuardHome.yaml` sync/backup/restore, binary process management, live UDP RFC 1035 DNS probe, configurable non-root DNS port (default `5335`, rejects `5353`), and isolated HTTPS origin with Caddy + `python_tls` cookie/host parity. **Left disabled automatically during install when the `AdGuardHome` binary is not installed.** |
| `telegram_bot` *(opt-in)* | — | Daemon | Pure Python stdlib HTTPS long-polling bot with fail-closed `allowed_user_ids` allowlist. **Left disabled automatically during install and refuses to start unless `TELEGRAM_BOT_TOKEN` and `allowed_user_ids` / `TELEGRAM_CHAT_ID` are configured.** |

---

## 2. Background Watchers (`omega-ctl watch <name|all>`)

- `connectivity`: Monitors private gateway reachability with consecutive-failure hysteresis and recovery notifications.
- `cpu`: Monitors sustained high CPU and thermal zones (persists `/proc/stat` deltas across separate cron runs; reports `sample_mode: "unavailable"` when SELinux denies `/proc/stat`).
- `energy`: Monitors AC power loss/recovery and low/critical battery thresholds (honestly reports `unavailable` when no battery sensor exists).
- `network`: Alerts once when new untrusted MAC addresses appear on the LAN (where ARP/neighbor table is readable).
- `public_ip`: Opt-in (disabled by default) external IP change tracker over strict HTTPS.
- `daily_report`: Generates and dispatches a bilingual EN/ES health digest via `Notifier`.

---

## 3. Installation Profiles

- **`minimal`:** `hub`, `services`, `monitor`
- **`standard`:** `minimal` + `hosts`, `netwatch`, `speedtest`
- **`full`:** `standard` + `wireguard`, `ambient` (plus `adguard` if the `AdGuardHome` binary is installed, and `telegram_bot` only if credentials and allowlist are already configured)

---

## 4. Unified CLI Reference (`bin/omega-ctl`)

| Command | Flags / Arguments | Purpose |
| :--- | :--- | :--- |
| `init` | `--lan-ip`, `--hub-port`, `--services-port`, `--monitor-port`, `--profile`, `--engine`, `--lang`, `--server-name`, `--pin`, `--pin-stdin` | Bootstrap config, PIN (supports `--pin-stdin` to keep PIN out of argv), Hub keys, session epoch, SAN TLS cert, and `Caddyfile`. |
| `start` | `[module]` | Start all enabled configured modules (back-ends first, `hub` last) or a single module. |
| `stop` | `[module] [--no-manual-mark] [--verify-clean]` | Stop enabled modules + any disabled orphans (or one module). Records a boot-bound manual-stop marker unless `--no-manual-mark` is passed; `--verify-clean` exits non-zero if any instance PID remains. |
| `restart` | `[module]` | Restart all enabled configured modules or a single module. |
| `boot` | — | Boot sequence: acquires `termux-wake-lock` when present, rotates `session_epoch.json`, regenerates artifacts non-destructively, and starts enabled modules. |
| `status` | `[--json]` | Live PIDs, bound ports, RSS memory, operational/degraded states, and disabled orphan warnings. |
| `doctor` | `[--json] [--config-only]` | Reports `config_ok`, `operational_ok`, `optional_unavailable`, duplicate PIDs, and orphans (exits non-zero when runnable services are down or duplicated unless `--config-only`). |
| `modules` | `[--enable ID \| --disable ID]` | List or toggle modules (`--disable` stops the module and verifies `0` surviving PIDs before saving config; restarts running `hub` to apply route changes). |
| `render` | — | Regenerate `Caddyfile`, Hub `index.html`, and safely sync `AdGuardHome.yaml` without overwriting custom AdGuard settings. |
| `set-pin` | `[--pin PIN \| --pin-stdin]` | Update Hub PIN using canonical validation (minimum 6 chars, rejects leading/trailing whitespace and control chars; `--pin-stdin` avoids exposing PIN in argv). |
| `rotate-hub-key` | `[--no-restart]` | Immediately revoke all browser sessions by rotating `hub.key` & `session_epoch.json`, regenerating Hub artifacts, and reloading/restarting `hub` automatically (pass `--no-restart` to defer Hub restart). |
| `supervise` | — | Single-instance (`flock`) crash recovery, disabled-orphan cleanup, hung-socket restart, deduplication, and runaway-CPU guard. |
| `logrotate` | — | In-place inode-preserving log truncation (`*.log` → `.1` snapshot + tail truncation) to protect phone eMMC flash. |
| `watch` | `<name\|all>` | Execute one pass of a specific watcher or all watchers and print JSON telemetry. |
| `wg-sweep` | — | Sweep expired WireGuard guest peers (`profile_only` and `local_interface`). |
| `wg-reconcile` | — | Reconcile WireGuard JSON store against an authorized local `wg` interface (`apply_to_interface: true`). |
| `adguard-status` | — | Independent diagnostics for AdGuard HTTPS proxy, binary process, loopback backend, and live UDP RFC 1035 DNS probe. |
| `adguard-restore-backup` | — | Restore `AdGuardHome.yaml` from `AdGuardHome.yaml.bak`. |
| `backup` | `[--include-secrets]` | Create a `0600` local `.tar.gz` archive under `~/.local/share/omega-server/backups/` (includes `data/speedtest_history.json`; excludes `hub.key`, `auth.json`, `auth.fails.json`, `.env`, `wireguard.json`, `Caddyfile`, `AdGuardHome.yaml*`, and `*.key`/`*.pem` by default). |
| `restore` | `<archive> [--dry-run] [--json]` | Safely inspect (`--dry-run`) or restore a configuration backup archive with strict `config/`/`data/` path-traversal filtering and automatic pre-restore safety backup. |
| `update` | `[--pull] [--restart]` | Create backup, optionally fast-forward Git (`--pull`), validate config, regenerate artifacts non-destructively, restart active services, and verify with `doctor`. |
