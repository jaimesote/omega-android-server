# Changelog

All notable changes to **Omega Server** (`omega-android-server`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] — 2026-12-30

- Supervisor: verify stops, duplicates, process identity and startup before reporting
  success. CPU notifications describe stops, not restarts. Errors reach cron and CLI.
- Reinstall: include Boot, both Widget shortcuts and final diagnostics in rollback.
- Restore: validate contents before changes; save overwritten destinations and undo
  completed writes if a later one fails. Rotate logs in bounded binary blocks.
- Update: require the actual Git checkout/worktree for `--pull`, then run the new CLI.
- Preserve the instance ownership and canonical purge safeguards. Telegram `/help`,
  `/start` and `/ayuda` now explain host IDs and Wake-on-LAN in English and Spanish.
- See [maintenance limits](docs/INSTALLATION.md#maintenance-boundaries-101) before upgrading.

## [1.0.0] — 2026-12-25

Initial public open-source release of **Omega Server** — a clean-room, modular control plane built with zero third-party Python packages and zero external frontend dependencies for Android/Termux and Linux home servers.

### Added

- **Core Architecture & Zero-Third-Party-Package Runtime (`omega_server/core/`):**
  - Pure Python 3.11+ standard library runtime (`0` `pip` packages, `0` external JS/CSS CDNs; requires host `Python 3.11+`, `Bash`, and `OpenSSL`).
  - XDG-compliant separation between read-only code and runtime config/data/state (`0700` / `0600`).
  - Anti-CPU-burn `OmegaHTTPServer` with non-blocking `accept()` backoff, bounded 16-thread concurrency, and `10 s` socket timeouts.
  - OpenSSL X.509 v3 SAN certificate generator (`omega-server.crt` for Hub IP/DNS; DNS-only `adguard.crt` for isolated AdGuard origin).
  - Pure-Python offline SVG QR code generator (`omega_server/core/qrcode_svg.py`).
  - Bilingual English/Spanish dark responsive UI (`omega_server/web/`).
- **10 Modular Services & Web Panels (`omega_server/modules/`):**
  - `hub` — Dual-engine TLS 1.2/1.3 HTTPS reverse proxy (**Caddy v2** + built-in **`python_tls`**) with full feature and security parity.
  - `services` — Live service/port/RSS manager and Hub SSO v2 session issuer.
  - `monitor` — Honest real-time CPU, RAM, storage, battery (including Termux:API voltage), and thermal telemetry (`Not available` when blocked by SELinux).
  - `hosts` — RFC1918 host registry with separate `POST` create (unique slugs, `409` on duplicate) / `PUT` edit, non-root TCP/ICMP probes, and stdlib UDP Wake-on-LAN.
  - `netwatch` — Private subnet neighbor watch (`ip neigh` / `/proc/net/arp`) with trusted MAC labeling and honest degradation on Android 11+ SELinux enforcing.
  - `speedtest` — Offline-capable LAN/VPN latency, jitter, download, and upload benchmark with local inline SVG sparkline.
  - `wireguard` — Safe default `profile_only` mode (X25519 keys, `.conf`, offline SVG QR, guest expiry sweep) plus opt-in `local_interface` (`wg set`) reconciliation.
  - `ambient` — Progressive chunked streaming with RFC 7233 `Range` (`206`/`416`, `HEAD`) and server speaker playback (`mpv`, `ffplay`, `termux-media-player`).
  - `adguard` — Non-destructive `AdGuardHome.yaml` sync/backup/recovery, binary lifecycle, live UDP RFC 1035 DNS probe, configurable non-root DNS port (default `5335`, blocks `5353`), and isolated HTTPS origin (`adguard.omega.local:8444`).
  - `telegram_bot` — Pure-stdlib HTTPS long-polling control bot with fail-closed `allowed_user_ids` allowlist.
- **6 Background Watchers (`omega_server/modules/watchers/`):**
  - `connectivity`, `cpu` (persists `/proc/stat` deltas across separate cron runs), `energy`, `network`, `public_ip` (opt-in), and bilingual `daily_report`.
- **Operations, Installer & Deployment (`bin/omega-ctl`, `omega_server/ops/`, `installer/`):**
  - Unified CLI (`init`, `start`, `stop`, `restart`, `boot`, `status`, `doctor`, `modules`, `render`, `set-pin`, `rotate-hub-key`, `supervise`, `logrotate`, `watch`, `wg-sweep`, `wg-reconcile`, `adguard-status`, `adguard-restore-backup`, `backup`, `restore`, `update`).
  - Single-instance `flock` supervisor, eMMC inode-preserving log rotation, and safe `omega-ctl restore [--dry-run]` archive restoration with path-traversal protection.
  - Bilingual interactive & non-interactive installer (`install.sh`) and verified data-preserving uninstaller (`uninstall.sh`).
  - User-level systemd unit (`contrib/systemd/omega-server.service`) and GitHub Actions CI with a dedicated real Caddy v2 parity job.

### Security

- **Hub SSO v2:** PBKDF2-HMAC-SHA256 PIN hashing (`200,000` iterations, canonical no-outer-whitespace validation), persistent exponential lockout backoff (`auth.fails.json`, `0600`), `__Host-omega_sess` (`HttpOnly; Secure; SameSite=Strict`), and verified `X-Omega-Hub` anti-spoofing provenance in both Caddy v2 (`admin off`) and `python_tls`.
- **SELinux-Safe Session Epoch:** Automatic fallback from `/proc/sys/kernel/random/boot_id` to a 256-bit CSPRNG + `CLOCK_BOOTTIME` `session_epoch.json` (`0600`) with fail-closed verification and reboot rotation.
- **CSRF & Headers:** Enforced `Origin` (including SAN-aligned `localhost` / `127.0.0.1` loopback handling) and `Sec-Fetch-Site` validation across `POST`, `PUT`, and `DELETE`, plus strict self-origin `Content-Security-Policy` (`frame-ancestors 'none'`), `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- **RFC 6265 AdGuard Cookie Isolation:** Dedicated HTTPS hostname with DNS-only SAN cert, `421 Misdirected Request` on mismatched `Host`, and selective stripping of `X-Omega-Hub` and `__Host-omega_sess` while preserving `agh_session`.
- **Secret-Safe Backups:** Default `omega-ctl backup` writes `0600` archives excluding `hub.key`, `auth.json`, `auth.fails.json`, `.env`, `wireguard.json`, `Caddyfile`, and `AdGuardHome.yaml*`.

### Fixed (Pre-Release Android 14 Hardening)

- Replaced `openssl` with `openssl-tool` in Termux preflight checks and installation instructions so fresh Termux setups have the `openssl` CLI binary available.
- Hardened `Termux:Boot` and `Termux:Widget` scripts with explicit Termux `$PREFIX/bin/bash` shebang and `PATH` export so post-reboot autostart works under Android's non-login boot environment.
- Made repeated `./install.sh` executions idempotent by stopping an existing instance before port allocation and added duplicate-PID detection in `omega-ctl doctor`.
- Updated `omega-ctl rotate-hub-key` to reload/restart `hub` automatically (with `--no-restart` opt-out) so provenance rotation never leaves Caddy returning `403`.
- Kept `adguard` opt-in when the `AdGuardHome` binary is absent and aligned Caddy error handling when AdGuard is not running.
- Fixed `ambient` status/stop tracking when using the `termux-media-player` backend, fixed `cpu` watcher `sample_mode` when `/proc/stat` is SELinux-denied, preserved Termux battery voltage telemetry, and fixed Android kernel release / device model formatting.
