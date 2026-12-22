# 🛰️ Omega Server (`omega-android-server`)

> **Turn any spare Android phone into a modular, secure-by-default home server using Termux — or run it on any Linux host with zero global dependencies.**

🇪🇸 [Leer en Español](README.es.md) · 📐 [Architecture](docs/02-ARCHITECTURE.md) · 🛠️ [Installation](docs/INSTALLATION.md) · 🧩 [Modules](docs/MODULES.md) · 🔒 [Security Model](docs/SECURITY.md)

---

## Why Omega Server?

Old Android phones draw 1–3 W, include a built-in UPS (battery), Wi-Fi, and multi-core ARM CPUs — making them ideal low-power home servers. **Omega Server** turns that hardware into a cohesive control plane with:

- **Single HTTPS Entrypoint & Hub SSO v2 (Caddy v2 + Built-in TLS Parity):** One TLS 1.2/1.3 port (`Caddy` v2.6.2+ or built-in stdlib `python_tls` proxy), `__Host-omega_sess` (`HttpOnly`, `Secure`, `SameSite=Strict`), PBKDF2-SHA256 PIN auth (200,000 iterations, unified no-outer-whitespace validation across CLI/installer/browser), persistent brute-force lockout, and verified anti-spoofing `X-Omega-Hub` provenance headers.
- **Zero-Root & SELinux-Resilient Design:** Works without root on Android/Termux and Linux. Handles OS/SELinux restrictions honestly (`Not available` instead of fabricated numbers), persists `/proc/stat` deltas across independent cron executions, and uses a CSPRNG + `CLOCK_BOOTTIME` `session_epoch.json` fallback when `boot_id` is unreadable.
- **Honest External Integrations:**
  - **AdGuard Home:** Preserves custom `AdGuardHome.yaml` settings (users, filters, upstreams) with backup/recovery, manages binary lifecycle and live UDP RFC 1035 DNS probing independently of the isolated HTTPS admin origin (`adguard.omega.local:8444`, DNS-only SAN cert, `421` on wrong `Host`, strips Hub cookies in both Caddy and `python_tls`), and never uses port `5353` (mDNS).
  - **WireGuard:** Explicitly separates unprivileged `profile_only` mode (keys, `.conf`, offline local SVG QR) from opt-in `local_interface` mode (`wg set` reconciliation with per-peer sync states and error retention).
  - **Telegram Bot:** Pure Python stdlib HTTPS long-polling with fail-closed allowlist; never auto-enabled or started when unconfigured.
- **Safe Lifecycle & Zero Orphans:** Disabling a module stops its process first; `uninstall.sh` stops all instance processes (including disabled orphans), verifies clean shutdown, aborts purge if shutdown cannot be guaranteed, and preserves user config/data by default.
- **Bilingual & Responsive UI:** Clean dark interface in **English and Spanish**, adapted for both mobile phones and desktop browsers.

---

## Architecture Overview

```text
  LAN Client (Browser / Phone)
            │
            ▼  HTTPS (TLS 1.2/1.3, SAN cert, Hub SSO v2 cookie)
  ┌───────────────────────────────────────────────────────────┐
  │   Central Hub Proxy (Caddy v2 or Built-in Python TLS)     │
  │   • Strips client X-Omega-Hub, injects trusted provenance │
  │   • Separate HTTPS hostname for AdGuard cookie isolation  │
  └───────┬──────────┬──────────┬──────────┬──────────┬───────┘
          │ 127.0.0.1 loopback only (never exposed on LAN)
          ▼          ▼          ▼          ▼          ▼
     /services/  /monitor/   /hosts/   /netwatch/ /speedtest/
     /wireguard/ /ambient/   + Background Watchers & Supervisor
```

Runtime files are cleanly separated from code using XDG directories:
- **Code:** `~/omega-server/` (read-only after install)
- **Config & Secrets (`0600`):** `~/.config/omega-server/` (`config.json`, `auth.json`, `hub.key`, `.env`, `Caddyfile`)
- **Data:** `~/.local/share/omega-server/` (TLS certs, rendered Hub assets, backups, ambient audio, history)
- **State:** `~/.local/state/omega-server/` (inode-preserving logs, locks, `session_epoch.json`, manual-stop markers)

---

## Modules & Root Compatibility Matrix

| Module | Route / Mode | Works Without Root | Optional Root Enhancement |
|---|---|---:|---|
| **Central Hub (HTTPS Proxy)** | `/` (port `8443`) | ✅ Full | Port `443` if desired |
| **Service & Port Manager** | `/services/` | ✅ Full | — |
| **System Monitor** | `/monitor/` | ✅ Honest telemetry | Reads `/proc/stat` if SELinux denies |
| **Hosts & Wake-on-LAN** | `/hosts/` | ✅ Full (stdlib UDP WoL) | — |
| **LAN Network Watch** | `/netwatch/` | ✅ Neighbor table (`ip neigh`) | Deeper ARP access if SELinux restricts `/proc/net/arp` |
| **Connection Speed Test** | `/speedtest/` | ✅ Full (100% offline LAN/VPN) | — |
| **WireGuard Manager** | `/wireguard/` | ✅ Profiles, guest expiry & SVG QR | Live `wg show dump` kernel telemetry |
| **Ambient Audio Player** | `/ambient/` | ✅ Browser stream + `mpv`/`termux-media-player` | — |
| **AdGuard Home (DNS)** | Isolated HTTPS (`adguard.omega.local:8444`) | ✅ Configurable DNS port (default `5335`, never `5353`) | Standard DNS port `53` |
| **Telegram Control Bot** | Stdlib daemon | ✅ Full (strict allowlist) | — |
| **Watchers (6 jobs)** | CLI / Cron (`omega-ctl watch`) | ✅ Full | Enhanced sensor access where restricted |

---

## Quick Start (Termux or Linux)

```bash
# 1. On Termux (Android), install minimal prerequisites:
pkg update && pkg install -y python openssl git
# Optional: pkg install -y caddy cronie mpv termux-api

# 2. Clone the repository
git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server

# 3. Run the interactive bilingual installer
./install.sh --lang en
```

Or run completely non-interactively in an isolated local environment (loopback):

```bash
./install.sh --non-interactive --lang en --profile standard \
  --lan-ip 127.0.0.1 --hub-port 18443 --pin 739150 --start
```

---

## Unified CLI (`bin/omega-ctl`)

```bash
./bin/omega-ctl status          # Live service status, PIDs, and RAM usage
./bin/omega-ctl doctor          # Security, permissions, TLS, and health check
./bin/omega-ctl start [module]  # Start all enabled modules or a single one
./bin/omega-ctl stop [module]   # Stop cleanly (records manual stop for supervisor)
./bin/omega-ctl supervise       # Single-instance health check, crash recovery & dedup
./bin/omega-ctl watch all       # Run connectivity, CPU, energy, network & report watchers
./bin/omega-ctl rotate-hub-key  # Immediately invalidate all active browser sessions
./bin/omega-ctl update          # Safe backup + artifact regeneration (preserves user data)
./uninstall.sh                  # Stops services & removes hooks, preserving config/data by default
```

---

## Validation Status & Running Tests Locally

> **Current Maturity:** Tested on isolated Linux (`x86_64`, non-root) with both **real Caddy 2.6.2** and **built-in `python_tls`** (42 automated unit, security, hygiene, and strict-TLS integration tests). Hardware validation on a **physical Android device with Termux, real SELinux enforcing, Termux:Boot, real `AdGuardHome` ARM64 binary, and real kernel `wg` interfaces** remains **pending** — see [`docs/M8-REVIEW-AND-FIXES.md`](docs/M8-REVIEW-AND-FIXES.md).

All tests run in temporary isolated `HOME` directories on loopback ports with **strict TLS certificate verification** (`ssl.CERT_REQUIRED`, `check_hostname=True`):

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

---

## License

Provisional **MIT License** — see [LICENSE](LICENSE). Verified upstream licenses for optional system dependencies are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
