# 🛰️ Omega Server (`omega-android-server`)

[![CI](https://github.com/jaimesote/omega-android-server/actions/workflows/ci.yml/badge.svg)](https://github.com/jaimesote/omega-android-server/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Zero pip deps](https://img.shields.io/badge/dependencies-0%20pip%20deps-10b981)
![Zero CDN](https://img.shields.io/badge/frontend-Zero%20CDN-10b981)
[![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6)](LICENSE)

> **Turn any spare Android phone into a modular, secure-by-default HTTPS home server using Termux — or run it on any Linux host with zero third-party Python packages and zero external frontend dependencies (stdlib Python 3.11+, vanilla JS/CSS; requires only Python, Bash, and OpenSSL).**

🇪🇸 [Leer en Español](README.es.md) · 📐 [Architecture](docs/ARCHITECTURE.md) · 🛠️ [Installation](docs/INSTALLATION.md) · 🧩 [Modules](docs/MODULES.md) · 🔒 [Security](docs/SECURITY.md) · 🧪 [Testing & Benchmarks](docs/TESTING.md) · 📜 [Changelog](CHANGELOG.md) · 🗺️ [Roadmap](ROADMAP.md)

> **Origin & Validation Status:** Omega Server is the clean-room, open-source rewrite of a personal 24/7 Xiaomi Redmi / Termux homelab server, redesigned from scratch to be hardware-agnostic, free of third-party Python or frontend packages, and secure by default. `v1.0.0` is verified locally on Linux (full unit, security, and strict-TLS integration suite with both real Caddy v2 and built-in `python_tls` parity) and end-to-end on Android 14 Termux emulation (`T3_Pixel_8`); remote GitHub Actions matrix verification (`Python 3.11–3.14` + `caddy-integration`) runs on push, and physical ARM64 smartphone soak testing remains honestly pending — see [Testing & Benchmarks](docs/TESTING.md).

---

## Screenshots

| Central Hub (Desktop) | Central Hub (Mobile) |
| :---: | :---: |
| ![Central Hub Desktop](docs/assets/hub-desktop.png) | ![Central Hub Mobile](docs/assets/hub-mobile.png) |

| System Monitor (Desktop) |
| :---: |
| ![System Monitor Desktop](docs/assets/monitor-desktop.png) |

---

## Try It in 30 Seconds on Linux (Zero-Pollution Sandbox)

Evaluate the full live HTTPS dashboard on your machine without Android, without `sudo`, and without touching your `$HOME` or XDG config directories:

```bash
DEMO_DIR="$(mktemp -d)" && \
  git clone --depth 1 https://github.com/jaimesote/omega-android-server.git "$DEMO_DIR/repo" && \
  HOME="$DEMO_DIR/sandbox" XDG_CONFIG_HOME="$DEMO_DIR/sandbox/.config" XDG_DATA_HOME="$DEMO_DIR/sandbox/.local/share" XDG_STATE_HOME="$DEMO_DIR/sandbox/.local/state" \
  "$DEMO_DIR/repo/install.sh" --non-interactive --lang en --profile standard \
  --engine python_tls --lan-ip 127.0.0.1 --hub-port 18443 --pin 739150 --start
# Open https://127.0.0.1:18443/ in your browser (PIN: 739150)

# Clean up completely when finished (0 residual processes; deletes ONLY "$DEMO_DIR"):
HOME="$DEMO_DIR/sandbox" XDG_CONFIG_HOME="$DEMO_DIR/sandbox/.config" XDG_DATA_HOME="$DEMO_DIR/sandbox/.local/share" XDG_STATE_HOME="$DEMO_DIR/sandbox/.local/state" \
  "$DEMO_DIR/repo/bin/omega-ctl" stop --no-manual-mark --verify-clean && rm -rf -- "$DEMO_DIR"
```

---

## Why Omega Server?

Spare Android phones draw 1–3 W, ship with a built-in UPS (their battery), Wi-Fi, and multi-core ARM CPUs — making them ideal low-power homelab nodes. **Omega Server** turns that hardware into a cohesive control plane engineered with:

- **Single HTTPS Entrypoint & Hub SSO v2 (Caddy v2 + Built-in TLS Parity):** One TLS 1.2/1.3 entrypoint (`Caddy` v2.6.2+ with `admin off`, or built-in stdlib `python_tls`), `__Host-omega_sess` (`HttpOnly`, `Secure`, `SameSite=Strict`), PBKDF2-SHA256 PIN auth (`200,000` iterations, canonical no-outer-whitespace validation, persistent exponential lockout backoff), CSRF `Origin` + `Sec-Fetch-Site` enforcement across `POST`/`PUT`/`DELETE`, strict self-origin `Content-Security-Policy`, and anti-spoofing `X-Omega-Hub` provenance headers.
- **Zero-Root & SELinux-Resilient Design:** Runs without root on Android/Termux and Linux. Reports `Not available` honestly whenever Android SELinux denies `/proc/stat`, `/proc/loadavg`, `/proc/net/arp`, or `NETLINK_ROUTE`, persists `/proc/stat` deltas across independent cron executions, and falls back to a `0600` CSPRNG + `CLOCK_BOOTTIME` `session_epoch.json` when `/proc/sys/kernel/random/boot_id` is unreadable.
- **Honest External Integrations:**
  - **AdGuard Home *(opt-in)*:** Preserves custom `AdGuardHome.yaml` settings with backup/recovery, runs independent binary + live UDP RFC 1035 DNS probes, isolates the web admin on its own HTTPS hostname (`adguard.omega.local:8444`, DNS-only SAN cert, `421` on wrong `Host`, Hub cookie stripping in both Caddy and `python_tls`), and blocks port `5353` (mDNS).
  - **WireGuard:** Cleanly separates unprivileged `profile_only` mode (X25519 keys via `wg` or `openssl`, `.conf`, offline pure-Python SVG QR, expiring guest peers) from opt-in `local_interface` mode (`wg set` reconciliation with per-peer sync states).
  - **Telegram Bot *(opt-in)*:** Pure Python stdlib HTTPS long-polling with fail-closed `allowed_user_ids` allowlist; zero GPL Python dependencies.
- **Safe Lifecycle & Zero Orphans:** Idempotent installer, duplicate-PID detection in `doctor`, secret-free `0600` backups (`omega-ctl backup` / `restore`), automatic Hub restart on `rotate-hub-key`, and verified stop-before-purge in `uninstall.sh`.
- **Bilingual & Responsive UI:** Clean dark interface in **English and Spanish**, zero external CDNs, tailored for both phones and desktop monitors.

---

## Measured Benchmarks & Design Decisions

Measured on **Android 14 Termux (`T3_Pixel_8`, SELinux Enforcing, non-root)** — full methodology in [`docs/TESTING.md`](docs/TESTING.md) and trade-offs in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md):

| Profile / Metric | Measured Result |
| :--- | :--- |
| **`minimal` / `standard` / `full` Idle RAM (RSS)** | **`~108 MB`** (3 procs) · **`~188 MB`** (6 procs) · **`~247 MB`** (8 procs) |
| **Idle CPU Utilization** | **`0.0–0.1%`** |
| **180 Concurrent HTTPS Requests Burst** (incl. 60 × 1 MB payloads in `13.26 s`) | **`~249 MB`** RSS (`+2 MB` delta) · **`0.5–1.0%`** CPU · **`0 / 180` errors** |
| **Runtime Dependencies** | **`0` `pip` packages** · **`0` external CDNs** (host system tools required: `Python 3.11+`, `Bash`, `OpenSSL`; optional: `Caddy`, `AdGuardHome`, `wg`, `mpv`) |

Key engineering decisions:
- **RFC 6265 AdGuard Hostname Isolation:** Dedicated hostname + DNS-only SAN cert + `421` defense prevents cross-app cookie exposure that port-only separation cannot stop.
- **SELinux-Safe `CLOCK_BOOTTIME` Session Epoch:** Preserves automatic reboot session revocation even when Android denies `/proc/sys/kernel/random/boot_id`.
- **Non-Root DNS Port `5335` (Never `5353`):** Avoids mDNS/Android NSD collisions by construction.
- **eMMC Inode-Preserving Log Truncation:** Protects smartphone flash storage without breaking open daemon file descriptors.

---

## Architecture Overview

```text
  LAN / VPN Client (Browser / Phone)
            │
            ▼  HTTPS (TLS 1.2/1.3, SAN cert, Hub SSO v2 cookie)
  ┌───────────────────────────────────────────────────────────┐
  │   Central Hub Proxy (Caddy v2 or Built-in python_tls)     │
  │   • Strips client X-Omega-Hub, injects trusted provenance │
  │   • Separate HTTPS hostname for AdGuard cookie isolation  │
  └───────┬──────────┬──────────┬──────────┬──────────┬───────┘
          │ 127.0.0.1 loopback only (never exposed on LAN)
          ▼          ▼          ▼          ▼          ▼
     /services/  /monitor/   /hosts/   /netwatch/ /speedtest/
     /wireguard/ /ambient/   + 6 Background Watchers & Supervisor
```

Runtime files are cleanly separated from immutable repository code via XDG directories:
- **Code:** `~/omega-server/` (read-only after install)
- **Config & Secrets (`0600`):** `~/.config/omega-server/` (`config.json`, `auth.json`, `hub.key`, `.env`, `Caddyfile`)
- **Data:** `~/.local/share/omega-server/` (TLS SAN certs, rendered Hub assets, backups, ambient audio, history)
- **State:** `~/.local/state/omega-server/` (inode-preserving logs, locks, `session_epoch.json`, manual-stop markers)

---

## Modules & Root Compatibility Matrix

| Module | Route / Mode | Works Without Root | Optional Root Enhancement |
| :--- | :--- | :--- | :--- |
| **Central Hub (HTTPS Proxy)** | `/` (port `8443`) | ✅ Full (`1024–65535`) | — |
| **Service & Port Manager** | `/services/` | ✅ Full | — |
| **System Monitor** | `/monitor/` | ✅ Honest telemetry | Reads `/proc/stat` if SELinux denies |
| **Hosts & Wake-on-LAN** | `/hosts/` | ✅ Full (stdlib UDP WoL) | — |
| **LAN Network Watch** | `/netwatch/` | ⚠️ Limited on Android 11+ without root (SELinux blocks `NETLINK_ROUTE` / `/proc/net/arp`); full on Linux | — |
| **Connection Speed Test** | `/speedtest/` | ✅ Full (100% offline LAN/VPN) | — |
| **WireGuard Manager** | `/wireguard/` | ✅ `profile_only` (keys, guest expiry & offline SVG QR) | Live `wg set` / `wg show dump` kernel interface |
| **Ambient Audio Player** | `/ambient/` | ✅ Browser `Range` stream + `mpv`/`ffplay`/`termux-media-player` | — |
| **AdGuard Home (DNS)** *(opt-in)* | Isolated HTTPS (`adguard.omega.local:8444`) | ✅ Configurable DNS port (default `5335`, never `5353`) | Standard DNS port `53` (`use_root: true`) |
| **Telegram Control Bot** *(opt-in)* | Stdlib daemon | ✅ Full (strict allowlist) | — |
| **Watchers (6 jobs)** | CLI / Cron (`omega-ctl watch`) | ✅ Full | — |

---

## Quick Start (Android Termux or Linux)

```bash
# 1. On Termux (Android from F-Droid), install minimal prerequisites:
pkg update && pkg upgrade -y -o Dpkg::Options::="--force-confold"
pkg install -y python openssl-tool git
# Optional recommended packages:
pkg install -y caddy cronie mpv termux-api

# 2. Clone the repository
git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server

# 3. Run the interactive bilingual installer
./install.sh --lang en
```

See [`docs/INSTALLATION.md`](docs/INSTALLATION.md) for Android 13/14 permissions, `Termux:Boot` first-open setup, `cronie` crontab examples, `AdGuardHome` binary placement, and user-level `systemd` ([`contrib/systemd/omega-server.service`](contrib/systemd/omega-server.service)).

---

## Unified CLI (`bin/omega-ctl`)

```bash
./bin/omega-ctl status                    # Live service status, PIDs, ports & RAM usage
./bin/omega-ctl doctor                    # Config, security, TLS, duplicate-PID & orphan diagnostics
./bin/omega-ctl start [module]            # Start all enabled modules or a single one
./bin/omega-ctl stop [module]             # Stop cleanly (records manual stop for supervisor)
./bin/omega-ctl supervise                 # Single-instance health check, crash recovery & dedup
./bin/omega-ctl watch all                 # Run connectivity, CPU, energy, network, IP & daily watchers
./bin/omega-ctl rotate-hub-key            # Revoke all browser sessions & reload Hub provenance
./bin/omega-ctl backup                    # Create secret-free 0600 local config archive
./bin/omega-ctl restore <file> --dry-run  # Preview or safely restore a backup archive
./bin/omega-ctl update --restart          # Backup + non-destructive artifact sync + restart
./uninstall.sh                            # Verified stop & hook cleanup (preserves config/data by default)
```

---

## Running Tests Locally

All tests run inside isolated temporary `HOME` directories on loopback ports with **strict TLS verification** (`ssl.CERT_REQUIRED`, `check_hostname=True`):

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

---

## License & Author

Released under the **MIT License** — see [`LICENSE`](LICENSE).
Created by **jaimesote**. Optional external tool licenses are documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
