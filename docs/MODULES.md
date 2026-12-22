# Modules & CLI Reference

## Web Panels & Services

| ID | Default Port | Proxy Route | Description |
|---|---:|---|---|
| `hub` | `8443` | `/` | Single HTTPS entrypoint (`caddy` v2 or built-in `python_tls`), Hub SSO v2 dashboard, static shared assets. |
| `services` | `8080` | `/services/` | Live service lifecycle (`start`/`stop`/`restart`), port conflict checks, RSS memory, Hub SSO login/logout endpoints. |
| `monitor` | `8090` | `/monitor/` | Honest real-time CPU, RAM, storage, battery, and thermal telemetry (`Not available` / `No disponible` when blocked by OS/SELinux). |
| `hosts` | `8085` | `/hosts/` | Multi-host LAN registry (`hosts.json`, RFC1918 only), separate create (`POST`, unique slugs, `409` on duplicate ID) and edit (`PUT /api/hosts/<id>`), non-root TCP/ICMP probe, stdlib UDP Wake-on-LAN. |
| `netwatch` | `8097` | `/netwatch/` | RFC1918 neighbor discovery (`ip neigh` / `/proc/net/arp`), trusted device labeling, unknown MAC detection. |
| `speedtest` | `8099` | `/speedtest/` | Offline-capable private LAN/VPN latency, jitter, download, and upload benchmark with local inline SVG sparkline. |
| `wireguard` | `8086` | `/wireguard/` | Distinguishes safe `profile_only` mode (X25519 keys, `.conf`, offline local SVG QR) from opt-in `local_interface` mode (`wg set` peer reconciliation with per-peer `sync_state` and retryable error tracking). |
| `ambient` | `8098` | `/ambient/` | Chunked progressive browser streaming with RFC 7233 `Range` (`206`/`416`, `HEAD`) across both backend and `python_tls`/Caddy proxies + optional server speaker playback (`mpv` / `ffplay` / `termux-media-player`). |
| `adguard` | `8444` (HTTPS) / `3000` (loopback) | `https://adguard.omega.local:8444/` | Non-destructive `AdGuardHome.yaml` sync/backup/restore, binary process management, live UDP RFC 1035 DNS probe, configurable non-root DNS port (default `5335`, rejects `5353`), and isolated HTTPS origin with full Caddy + `python_tls` cookie/host parity. |
| `telegram_bot` | — | Daemon | Pure Python stdlib HTTPS long-polling bot with fail-closed `allowed_user_ids` allowlist; stays disabled/unstarted when token or allowlist is missing. |

## Watchers (`omega-ctl watch <name|all>`)

- `connectivity`: Monitors private gateway reachability with consecutive-failure hysteresis and recovery alerts.
- `cpu`: Monitors sustained high CPU and thermal zones (when readable) with alert cooldown.
- `energy`: Monitors AC power loss/recovery and low/critical battery thresholds (honestly reports `unavailable` when no battery sensor exists).
- `network`: Alerts once when new untrusted MAC addresses appear on the LAN.
- `public_ip`: Opt-in (disabled by default) global IP change tracker over strict HTTPS.
- `daily_report`: Sends a bilingual EN/ES health digest via `Notifier`.

## Profiles

- **`minimal`:** `hub`, `services`, `monitor`
- **`standard`:** `minimal` + `hosts`, `netwatch`, `speedtest`
- **`full`:** `standard` + `wireguard`, `ambient`, `adguard`, `telegram_bot`

## CLI Commands (`bin/omega-ctl`)

- `init` — Bootstrap config, PIN, Hub keys, session epoch, SAN TLS cert, and Caddyfile.
- `start [mod]` / `stop [mod] [--verify-clean]` / `restart [mod]` — Service lifecycle control (`stop` cleans disabled orphan instance processes and verifies 0 residual PIDs).
- `boot` — Boot sequence (optional `termux-wake-lock`, rotates session epoch, renders artifacts preserving custom AdGuard YAML, starts enabled configured modules).
- `status [--json]` — Live PIDs, ports, RSS memory, operational/degraded states, and disabled orphan warnings.
- `doctor [--json] [--config-only]` — Differentiates `config_ok`, `operational_ok`, `optional_unavailable`, and `orphans` (exits non-zero if enabled runnable services are down unless `--config-only`).
- `modules [--enable ID | --disable ID]` — List or toggle modules (`--disable` stops the module and verifies 0 remaining PIDs before saving config).
- `set-pin` / `rotate-hub-key` — Update PIN (canonical validation rejecting outer whitespace) or immediately revoke all browser sessions.
- `supervise` — Single-instance (`flock`) crash recovery, disabled-orphan cleanup, hung-socket restart, deduplication, and runaway-CPU guard.
- `logrotate` — In-place inode-preserving log truncation to protect phone eMMC storage.
- `watch <name|all>` — Run one pass of background/scheduled watchers (CPU watcher persists `/proc/stat` deltas across separate cron runs).
- `wg-sweep` / `wg-reconcile` — Sweep expired WireGuard guests and reconcile authorized local interfaces.
- `adguard-status` / `adguard-restore-backup` — Independent proxy/backend/live-DNS diagnostics and backup recovery for `AdGuardHome.yaml`.
- `backup [--include-secrets]` — Create local config archive (excludes secrets and private keys by default).
- `update [--pull] [--restart]` — Create backup, validate config, regenerate Hub/AdGuard artifacts non-destructively, restart active services, and verify operational health.
