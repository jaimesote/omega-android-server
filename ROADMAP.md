# Roadmap — Omega Server (`omega-android-server`)

This roadmap tracks shipped milestones and planned public releases for **Omega Server**.

---

## `v1.0.0` — Public Open-Source Release (Shipped)

- [x] **Zero-Third-Party-Package Core (`omega_server/core/`):** Python 3.11+ stdlib runtime (`0 pip` packages, `0` external CDNs; host `Bash` and `OpenSSL` required), XDG path isolation, anti-CPU-burn `OmegaHTTPServer`, X.509 v3 SAN TLS generation, offline SVG QR generator, bilingual EN/ES dark responsive UI.
- [x] **Hardened Security Model:** Hub SSO v2 (`__Host-omega_sess`, PBKDF2-SHA256 200k + exponential backoff, CSRF on `POST`/`PUT`/`DELETE`, strict `Content-Security-Policy`, `CLOCK_BOOTTIME` SELinux epoch fallback, RFC 6265 AdGuard hostname isolation, secret-free `0600` backups).
- [x] **10 Modules & 6 Watchers:** `hub` (Caddy v2 + `python_tls` parity), `services`, `monitor`, `hosts` (RFC1918 + UDP WoL), `netwatch`, `speedtest`, `wireguard` (`profile_only` + opt-in `local_interface`), `ambient` (`Range` streaming + speaker playback), `adguard`, `telegram_bot`, and 6 scheduled watchers.
- [x] **Operations & Packaging:** `bin/omega-ctl` (including `restore`, `rotate-hub-key`, `supervise`, eMMC inode-preserving `logrotate`), interactive/non-interactive installer, verified data-preserving uninstaller, user-level `systemd` unit, and GitHub Actions CI with real Caddy v2 parity.
- [x] **Emulated Android 14 Termux Hardening:** End-to-end validation and pre-release fixes (`openssl-tool`, `Termux:Boot` `$PREFIX` PATH, idempotent reinstall, backup secret hygiene, honest SELinux degradation). See [`docs/TESTING.md`](docs/TESTING.md).

---

## `v1.1` — Physical ARM64 Hardware Validation & Android Telemetry Enhancements

- [ ] **Physical ARM64 Android Soak Testing:** 24h+ validation on physical ARM64/ARMv7 phones covering OEM battery managers (MIUI/HyperOS, OneUI), Android Doze windows, Android 12+ Phantom Process Killer endurance, real ARM64 `AdGuardHome` DNS `:5335` forwarding, physical LAN Wake-on-LAN, and real battery/thermal curves.
- [ ] **SELinux-Safe Active LAN Discovery Complement:** Optional non-root TCP/ICMP host-sweep mode for `netwatch` on Android 11+ devices where SELinux blocks `NETLINK_ROUTE` and `/proc/net/arp`, complementing passive neighbor table inspection honestly.
- [ ] **Enhanced Historical Metrics:** Lightweight rolling JSON ring buffers + inline SVG sparklines in `monitor` for RAM, battery discharge/voltage, and thermal trends (zero external charting libraries).
- [ ] **Guided Cron Provisioning:** Optional `--setup-cron` helper in `install.sh` / `omega-ctl` for installing `supervise`, `logrotate`, `watch all`, and `wg-sweep` entries into `cronie`.

---

## `v2.0` — Router Ecosystem & Extended Diagnostics

- [ ] **Optional OpenWrt / Router Integration Provider:** Opt-in read/sync adapter for OpenWrt/router gateways (DHCP lease discovery for `netwatch`, DNS forwarding helper for non-root AdGuard `:5335`, and router-side WireGuard peer reconciliation).
- [ ] **Phase 2B Speedtest (Loaded Latency / Bufferbloat):** Measure latency under simultaneous download/upload load alongside existing idle ping, jitter, and throughput metrics.
- [ ] **Pluggable Notification Targets:** Additional stdlib webhook adapters (e.g., ntfy, Gotify, generic HTTPS JSON webhooks) alongside local logs and Telegram.
