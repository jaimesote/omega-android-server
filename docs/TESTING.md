# Testing, Validation Matrix & Measured Benchmarks

Omega Server separates **automated Linux verification**, **emulated Android 14 Termux validation**, and **pending physical ARM64 hardware validation** so every maturity claim stays strictly evidence-backed.

---

## 1. Honest Three-Tier Validation Matrix

### Tier A — Automated Linux Verification Suite (`x86_64`, Linux, Non-Root)

Defined in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) for pushes to `main` and pull requests targeting `main` across Python `3.11`, `3.12`, `3.13`, and `3.14`. Local execution status is tracked separately from remote GitHub Actions execution (which runs once pushed):

| Layer | Scope | Target CI Matrix | Local Linux Status | Remote GitHub Actions |
| :--- | :--- | :--- | :---: | :---: |
| **Static & Syntax Checks** | `compileall` (`omega_server`, `installer`, `tests`), `py_compile bin/omega-ctl`, per-script `bash -n` on all `.sh` files, `node --check` on `common.js` | Python `3.11`, `3.12`, `3.13`, `3.14` | ✅ Passed (Python `3.14`) | ⏳ Pending post-push |
| **Unit Tests** (`tests/unit/`) | Config validation, XDG isolation, strict explicit vs. automatic port allocation & TOCTOU retry, SAN TLS generation, capabilities probing, i18n, module CRUD, WireGuard reconciliation, CPU watcher delta persistence, full Caddyfile `caddy adapt` verification | Python `3.11`, `3.12`, `3.13`, `3.14` | ✅ Passed (Python `3.14`) | ⏳ Pending post-push |
| **Security & Hygiene** (`tests/security/`) | Hub SSO v2, `boot_id`-denied `session_epoch.json` reboot rotation, CSRF `Origin` + `Sec-Fetch-Site`, `X-Omega-Hub` spoofing defense, PIN lockout backoff, secret-free backups, zero-secret/zero-CDN/zero-GPL repo hygiene | Python `3.11`, `3.12`, `3.13`, `3.14` | ✅ Passed (Python `3.14`) | ⏳ Pending post-push |
| **Strict-TLS Integration (`python_tls`)** (`tests/integration/`) | Full non-interactive install with isolated `--port-base`, strict `ssl.CERT_REQUIRED` + `check_hostname=True`, Hosts CRUD, Ambient RFC 7233 `Range` (`206`/`416`) + mid-stream cancellation, AdGuard `421` + multi-`Cookie` HTTP/1.1 header isolation matrix + `503` upstream-down HTML + live UDP RFC 1035 DNS double, orphan prevention, verified `--verify-clean` uninstall | Python `3.11`, `3.12`, `3.13`, `3.14` | ✅ Passed (Python `3.14`) | ⏳ Pending post-push |
| **Real Caddy v2 Integration** (`caddy-integration` job) | Dedicated Ubuntu CI job installing real **Caddy v2** (`2.6.2+`) and asserting both full `Caddyfile` `caddy adapt`/`validate` and `test_m8_full_parity_real_caddy_2_6_2` (including multi-`Cookie` HTTP/1.1 header matrix & `503` `handle_errors`) execute without skipping | Ubuntu + Caddy v2 + Python `3.12` | ✅ Passed (Caddy `2.6.2` + Python `3.14`) | ⏳ Pending post-push |

> Note on multi-`Cookie` header coverage: `test_m8_full_parity_real_caddy_2_6_2` sends repeated `Cookie` header lines over an HTTP/1.1 TLS socket (`multiple_cookie_headers_http11`) to verify header combining and Hub-cookie stripping in both Caddy v2 and `python_tls`; native HTTP/2 HPACK framing is not separately exercised by that test. All integration tests execute inside ephemeral `HOME` directories on loopback ports and **never** disable TLS certificate verification.

---

### Tier B — Emulated Android 14 Termux Validation (`T3_Pixel_8`)

Validated end-to-end on a clean Android 14 (API 34, `x86_64`) AVD running **SELinux `Enforcing`**, non-root Termux (`0.118.x`) + `Termux:Boot` + `Termux:API` + `Termux:Widget` installed from F-Droid, real `Caddy` v2 and built-in `python_tls`, `OpenSSL`, `cronie`, and `mpv` (OpenSL ES):

| Subsystem / Scenario | Result | Notes |
| :--- | :---: | :--- |
| Fresh non-root Termux install (`minimal`, `standard`, `full`) | ✅ Verified | Identified missing `openssl-tool` package in Termux docs/installer (fixed for `v1.0.0`) |
| X.509 v3 SAN TLS + Hub SSO v2 + CSRF + lockout + `session_epoch.json` | ✅ Verified | Tested via strict TLS and real Android browser (F-Droid Privacy Browser) |
| Web Panels: Hub, Services, Monitor, Hosts/WoL, Speedtest, WireGuard (`profile_only`), Ambient (`mpv` OpenSL ES) | ✅ Verified | Exact 102-byte UDP WoL magic packet capture, RFC 7233 `206` streaming, 35.5 KB offline SVG QR, live mobile Speedtest |
| Honest SELinux degradation (`Monitor` & `Netwatch`) | ✅ Verified | Android 14 SELinux blocks `/proc/stat`, `/proc/loadavg`, `/proc/net/arp`, and `NETLINK_ROUTE`; both panels return `available: false` cleanly instead of fake data |
| Watchers (all 6) & `cronie` (`crond`) execution | ✅ Verified | Confirmed live scheduled execution via Termux `crond` |
| Stability: `SIGKILL` recovery (`supervise`), Wi-Fi off/on recovery, reboot data persistence, `update --restart`, `uninstall.sh` | ✅ Verified | Identified `Termux:Boot` non-login `PATH` failure, `Caddyfile` backup leak, and idempotent reinstall drift — all fixed for `v1.0.0` |
| Mobile responsive UI (`1080×2400` portrait) EN & ES | ✅ Verified | Verified across all panels; documented AOSP WebView self-signed cert limitation |

#### Measured Benchmarks (Android 14 Termux Emulator, 4 vCPU, 2.4 GiB RAM)

| Profile / Workload | Running Processes | Measured RSS Memory | CPU Usage | Error Rate |
| :--- | :---: | :---: | :---: | :---: |
| **`minimal`** (`hub`, `services`, `monitor`) | 3 (`Caddy` + 2 Python) | **`~108 MB`** | `0.0–0.1%` idle | `0` |
| **`standard`** (`minimal` + `hosts`, `netwatch`, `speedtest`) | 6 (`Caddy` + 5 Python) | **`~188 MB`** | `0.0–0.1%` idle | `0` |
| **`full` (idle)** (`standard` + `wireguard`, `ambient`) | 8 (`Caddy` + 7 Python) | **`~247 MB`** | `0.0–0.1%` idle | `0` |
| **`full` (load burst)** — 180 concurrent HTTPS requests (incl. 60 × 1 MB transfers in `13.26 s`) | 8 (`Caddy` + 7 Python) | **`~249 MB`** (`+2 MB` delta) | `0.5–1.0%` active | **`0 / 180` (`0%`)** |

---

### Tier C — Physical ARM64 Android Hardware Validation (**Pending**)

Emulated `x86_64` Android passes do **not** replace physical ARM64 smartphone soak testing. The following items remain **honestly pending** on physical hardware (planned for `v1.1`):

- [ ] **Real `aarch64` / ARMv7 smartphone soak test (24h+):** Low-RAM memory pressure (2–3 GB devices), OEM battery killers (MIUI/HyperOS, OneUI), Android Doze maintenance windows, and multi-hour Android 12+ Phantom Process Killer endurance.
- [ ] **Real ARM64 `AdGuardHome` binary execution:** Live LAN DNS forwarding on `:5335` (and rooted `:53`) serving separate LAN client devices.
- [ ] **Physical Wi-Fi LAN multi-device validation:** Client CA certificate import on separate Android/iOS/desktop devices, physical PC Wake-on-LAN wake, and LAN neighbor scanning on kernels where ARP/netlink is permitted.
- [ ] **Real battery & thermal hardware telemetry:** Physical discharge curves, USB/AC power-loss hysteresis, and thermal threshold alerts.
- [ ] **Rooted kernel WireGuard (`local_interface` + `wg set`)** and **live Telegram Bot API polling** with a dedicated test bot token.

---

## 2. Running the Test Suite Locally

### On Linux

The tables above describe historical validation, not a 1.0.1 release gate. Even
`tests/unit` includes real installation in temporary homes, subprocesses and local
sockets. Use an isolated Linux environment with loopback, `/proc`, Bash, OpenSSL
and Python 3.11+. Install Caddy v2 for full parity; count skips separately.

For a no-network, no-subprocess smoke test (temporary files only):

```bash
python3 -B -m unittest tests.unit.test_instance_identity \
  tests.unit.test_v101.Maintenance.test_help_localized_and_authorized \
  tests.unit.test_v101.Maintenance.test_rotation_binary_snapshot_and_bounded_tail \
  tests.unit.test_v101.Maintenance.test_restore_dry_run_validates_contents_and_unique_targets
```

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

### On Termux (Android)

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
python3 -m unittest discover -s tests -t . -v
```

> If `caddy` is installed on `PATH`, the suite automatically executes the full **real Caddy v2** parity integration test alongside `python_tls`.
