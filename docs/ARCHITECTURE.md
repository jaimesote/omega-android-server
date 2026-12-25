# Architecture & Engineering Design

Omega Server (`omega-android-server`) is a modular control plane built with zero third-party Python packages and zero external frontend dependencies, designed to turn any spare Android smartphone running Termux—or any Linux host—into a LAN-only, secure-by-default home server.

---

## 1. Core Architectural Principles

1. **Zero Third-Party Python or Frontend Dependencies:** All 10 modules, 6 watchers, operational daemons, and installer logic run on the **Python 3.11+ standard library** (`0 pip` packages, `0` external JS/CSS CDNs), relying only on standard host system tools (`Bash` and `OpenSSL`).
2. **Secure by Default (Fail-Closed):** All internal web panels bind strictly to `127.0.0.1` and reject requests lacking a verified `X-Omega-Hub` provenance token (`403 Forbidden`). External LAN traffic terminates at a single TLS 1.2/1.3 HTTPS reverse proxy (`Caddy v2` or built-in `python_tls`).
3. **Zero Forced Root & Honest Telemetry:** The platform operates without root on Android/Termux and Linux. When OS or SELinux policies block `/proc/stat`, `/proc/loadavg`, `/proc/net/arp`, `NETLINK_ROUTE`, or thermal sysfs, Omega Server explicitly returns `available: false` (`Not available` / `No disponible`) instead of fabricating estimates.
4. **Immutable Code vs. XDG Runtime State:** Source code remains read-only after installation; secrets, certificates, configs, backups, and logs live in isolated XDG directories (`0700` / `0600`).

### XDG Directory Layout

| Role | Default Path | Override Env Var | Mode | Contents |
| :--- | :--- | :--- | :---: | :--- |
| **Immutable Code** | `~/omega-server/` | `OMEGA_REPO_DIR` | `0755` | Package source, CLI, installer, templates, tests |
| **Config & Secrets** | `~/.config/omega-server/` | `OMEGA_CONFIG_DIR` | `0700` / `0600` | `config.json`, `auth.json`, `auth.fails.json`, `hub.key`, `.env`, `Caddyfile`, `hosts.json`, `wireguard.json`, `AdGuardHome.yaml` |
| **Persistent Data** | `~/.local/share/omega-server/` | `OMEGA_DATA_DIR` | `0700` | TLS SAN certs (`certs/`), rendered Hub static files (`hub_www/`), `backups/`, `ambient/`, `speedtest_history.json`, optional `bin/AdGuardHome` |
| **Runtime State** | `~/.local/state/omega-server/` | `OMEGA_STATE_DIR` | `0700` | Inode-preserving logs (`logs/`), `flock` locks & `session_epoch.json` (`run/`), reboot-bound manual stop markers (`stops/`) |

---

## 2. Package & Repository Layout (`v1.0.0`)

```text
omega-server/
├── bin/
│   └── omega-ctl                   # Unified CLI (init, start, stop, restart, boot, status, doctor,
│                                   #   modules, render, set-pin, rotate-hub-key, supervise,
│                                   #   logrotate, watch, wg-sweep, wg-reconcile, adguard-status,
│                                   #   adguard-restore-backup, backup, restore, update)
├── contrib/
│   └── systemd/
│       └── omega-server.service    # User-level systemd unit for Linux hosts
├── examples/                       # Sanitized JSON/.env templates & XDG placement guide
├── installer/
│   ├── checks.py                   # Preflight checks, Termux pkg checks, conflict-free port allocator
│   ├── wizard.py                   # Interactive & non-interactive bilingual installer (EN/ES)
│   └── templates/
│       ├── shortcuts/              # Termux:Widget server-mode / normal-mode wrappers
│       └── wireguard/              # Standalone guest-peer helper templates
├── omega_server/
│   ├── core/
│   │   ├── auth.py                 # PBKDF2-SHA256 PIN, exponential lockout, Hub SSO v2, CLOCK_BOOTTIME epoch
│   │   ├── capabilities.py         # OS/Termux/SELinux/root/boot_id/sensor/binary probing
│   │   ├── config.py               # Schema-validated JSON config, atomic fsync writes, XDG paths, .env loader
│   │   ├── i18n.py                 # Bilingual EN/ES catalog helpers
│   │   ├── network.py              # RFC1918 detection, SIOCGIFADDR fallback, stdlib UDP Wake-on-LAN
│   │   ├── notifier.py             # Local log + optional stdlib Telegram notification dispatcher
│   │   ├── process.py              # /proc PID verification, flock locks, zombie-safe shutdown, RSS telemetry
│   │   ├── qrcode_svg.py           # Pure-Python offline SVG QR code generator (no CDN)
│   │   ├── registry.py             # Declarative registry of all 10 modules and 3 profiles
│   │   ├── server.py               # OmegaHTTPServer (non-blocking accept backoff, 16-slot cap, CSP headers)
│   │   ├── tls.py                  # OpenSSL X.509 v3 SAN cert generator (Hub IP/DNS & AdGuard DNS-only)
│   │   └── web_panel.py            # Shared Hub SSO gate, static asset serving, loopback launcher
│   ├── modules/
│   │   ├── hub/                    # Caddy v2 renderer, Hub index.html generator & built-in python_tls proxy
│   │   ├── services/               # Service lifecycle manager & Hub SSO login/logout issuer
│   │   ├── monitor/                # Honest real-time CPU, RAM, storage, battery & thermal panel
│   │   ├── hosts/                  # RFC1918 LAN host registry, TCP/ICMP probes & UDP Wake-on-LAN
│   │   ├── netwatch/               # Neighbor discovery (ip neigh / /proc/net/arp) & trusted MAC inventory
│   │   ├── speedtest/              # Offline LAN/VPN ping, jitter, DL/UL benchmark + inline SVG sparkline
│   │   ├── wireguard/              # profile_only vs local_interface peer manager, guest expiry & SVG QR
│   │   ├── ambient/                # Chunked HTTP Range (206/416) streaming + mpv/ffplay/termux-media-player
│   │   ├── adguard/                # Non-destructive YAML sync, binary lifecycle, UDP DNS probe, isolated HTTPS
│   │   ├── telegram_bot/           # Pure-stdlib HTTPS long-polling bot (fail-closed allowlist)
│   │   └── watchers/               # 6 jobs: connectivity, cpu, energy, network, public_ip, daily_report
│   ├── ops/
│   │   ├── backup.py               # 0600 local tar.gz backup (secret-free default) & safe restore
│   │   ├── diagnostics.py          # omega-ctl doctor (config_ok, operational_ok, duplicates & orphans)
│   │   ├── logrotate.py            # eMMC-friendly in-place inode-preserving log truncation
│   │   └── supervisor.py           # Single-instance flock recovery, dedup, hung-socket & CPU runaway guard
│   └── web/
│       ├── i18n/{en,es}.json       # Bilingual UI dictionaries
│       └── shared/{theme.css,common.js}
├── tests/                          # Unit, security, repo hygiene & isolated strict-TLS integration tests
├── install.sh                      # Safe bootstrap wrapper
└── uninstall.sh                    # Verified stop, hook removal & data-preserving uninstaller
```

---

## 3. System Architecture Diagram

```mermaid
flowchart TB
    Client["LAN / VPN Client (Browser / Phone)"]

    subgraph Edge["TLS 1.2/1.3 Ingress Layer (Dual-Engine Parity)"]
        HubProxy["Central Hub Proxy (:8443)\nCaddy v2 (admin off) OR Built-in python_tls\nStrips client X-Omega-Hub · Injects provenance"]
        AGProxy["Isolated AdGuard Origin (:8444)\nadguard.omega.local (DNS-only SAN cert)\n421 on wrong Host · Strips Hub cookie"]
    end

    subgraph Panels["Loopback-Only Web Panels (127.0.0.1 — Require X-Omega-Hub + Hub SSO v2)"]
        HubUI["Hub Static UI (/ · /shared/*)"]
        Services["services (:8080)\nLifecycle + SSO Issuer"]
        Monitor["monitor (:8090)\nHonest Telemetry"]
        Hosts["hosts (:8085)\nRFC1918 + UDP WoL"]
        Netwatch["netwatch (:8097)\nARP / Neighbor Watch"]
        Speedtest["speedtest (:8099)\nOffline LAN/VPN Bench"]
        WireGuard["wireguard (:8086)\nX25519 + Offline SVG QR"]
        Ambient["ambient (:8098)\nRange Stream + Speaker"]
    end

    subgraph External["Optional Integrations & Daemons"]
        AGBin["adguard (127.0.0.1:3000 + DNS :5335)\nExternal AdGuardHome Binary"]
        TGBot["telegram_bot\nStdlib HTTPS Long-Polling (Allowlist)"]
    end

    subgraph Watchers["6 Scheduled Watchers (omega-ctl watch)"]
        W1["connectivity · cpu · energy\nnetwork · public_ip · daily_report"]
    end

    subgraph Ops["Control & Resilience Layer"]
        CLI["bin/omega-ctl"]
        Sup["supervisor (flock)\nCrash/Dedup/CPU Guard"]
        LR["logrotate\nInode-Preserving eMMC"]
        Doc["diagnostics & backup\ndoctor · backup · restore"]
    end

    Client -->|"HTTPS :8443 (SAN IP/DNS)"| HubProxy
    Client -->|"HTTPS :8444 (SNI adguard.omega.local)"| AGProxy

    HubProxy --> HubUI
    HubProxy -->|"/services/"| Services
    HubProxy -->|"/monitor/"| Monitor
    HubProxy -->|"/hosts/"| Hosts
    HubProxy -->|"/netwatch/"| Netwatch
    HubProxy -->|"/speedtest/"| Speedtest
    HubProxy -->|"/wireguard/"| WireGuard
    HubProxy -->|"/ambient/"| Ambient

    AGProxy -->|"127.0.0.1:3000 (no Hub cookie)"| AGBin

    CLI --> HubProxy
    CLI --> Panels
    CLI --> External
    CLI --> Watchers
    Sup --> HubProxy
    Sup --> Panels
    Sup --> External
    LR --> Ops
    Doc --> Ops
```

---

## 4. Hub SSO v2, CSRF & AdGuard Cookie Isolation Flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (LAN Client)
    participant P as Hub Proxy (:8443 Caddy / python_tls)
    participant S as services Backend (127.0.0.1:8080)
    participant M as Panel Backend (e.g. hosts 127.0.0.1:8085)
    participant A as AdGuard Proxy (adguard.omega.local:8444)
    participant AG as AdGuardHome (127.0.0.1:3000)

    Note over B,S: 1. Authentication (Hub SSO v2)
    B->>P: POST /services/api/hub/login (Origin + Sec-Fetch-Site + PIN)
    P->>P: Strip client X-Omega-Hub, inject trusted HUB_PROVENANCE
    P->>S: Forward POST /api/hub/login + X-Omega-Hub
    S->>S: Verify X-Omega-Hub, CSRF Origin/Sec-Fetch-Site, PBKDF2-SHA256 PIN + backoff
    S->>S: Resolve boot_id OR CLOCK_BOOTTIME session_epoch.json (0600)
    S-->>P: 200 OK + Set-Cookie __Host-omega_sess (HttpOnly; Secure; SameSite=Strict)
    P-->>B: 200 OK + HSTS + CSP + security headers

    Note over B,M: 2. State-Changing Panel Request (POST / PUT / DELETE)
    B->>P: PUT /hosts/api/hosts/nas-box (Cookie + Origin + Sec-Fetch-Site)
    P->>P: Strip client X-Omega-Hub, inject HUB_PROVENANCE
    P->>M: Forward PUT /api/hosts/nas-box + X-Omega-Hub + Cookie
    M->>M: Verify provenance + HMAC-SHA256 token + epoch + CSRF Origin/Sec-Fetch-Site
    M-->>P: 200 OK (updated host JSON)
    P-->>B: 200 OK

    Note over B,AG: 3. RFC 6265 AdGuard Hostname Isolation
    B->>A: GET /control/status (SNI + Host: adguard.omega.local:8444)
    alt Wrong Host header (e.g. bare LAN IP)
        A-->>B: 421 Misdirected Request
    else Valid Host: adguard.omega.local
        A->>A: Strip X-Omega-Hub & __Host-omega_sess (preserve agh_session)
        A->>AG: Forward GET /control/status to 127.0.0.1:3000
        AG-->>A: 200 OK
        A-->>B: 200 OK
    end
```

---

## 5. Key Engineering Trade-offs

| Decision | Chosen Design | Alternative Considered | Rationale & Trade-off |
| :--- | :--- | :--- | :--- |
| **Zero third-party Python/frontend packages** | `0` `pip` packages and `0` external CDNs across all 10 modules, 6 watchers, and offline SVG QR generation (only host `Python 3.11+`, `Bash`, and `OpenSSL` required). | FastAPI/Flask + `pyTelegramBotAPI` + CDN JS bundles. | Eliminates ARM64/Termux native wheel build failures, GPL license contamination (`telebot`), and Internet reliance for offline LAN dashboards. Trade-off: custom lightweight HTTP routing and inline SVG rendering. |
| **Dual HTTPS proxy parity** | Primary `Caddy v2` (`admin off`) plus built-in stdlib `python_tls` fallback with identical provenance, `Range`, and AdGuard `421` semantics. | Caddy-only or unencrypted HTTP fallback. | Guarantees strict TLS 1.2/1.3 even on minimal hosts or containers without Caddy, with zero insecure fallback. Trade-off: maintaining automated parity tests across both engines. |
| **RFC 6265 AdGuard isolation** | Separate HTTPS hostname (`adguard.omega.local:8444`), DNS-only SAN cert (`adguard.crt`), `421` on wrong `Host`, and selective cookie stripping. | Serving AdGuard on `https://<lan_ip>:8444` or plain HTTP `:3000`. | RFC 6265 scopes cookies by host, not port; sharing an IP risks cross-app cookie exposure or cookie tossing. Trade-off: non-root Android clients need a router DNS entry or SSH tunnel to resolve `.local`. |
| **`CLOCK_BOOTTIME` SELinux epoch fallback** | Prefer `/proc/sys/kernel/random/boot_id`; if SELinux returns `EACCES`, store a 256-bit CSPRNG token + `CLOCK_BOOTTIME` anchor in `session_epoch.json` (`0600`). | Constant fallback string or disabling boot-bound session revocation. | Preserves automatic session invalidation across reboots without weakening security when SELinux restricts `/proc/sys/kernel/random/boot_id`. Fails closed if missing or group/world-readable. |
| **AdGuard DNS port `5335` (blocks `5353`)** | Default non-root DNS port `5335`; `validate_config()` explicitly rejects `5353` and ports `<1024` without `use_root: true`. | Auto-selecting `5353` or requiring root for `:53`. | Port `5353/UDP` collides with mDNS (Avahi / Android NSD). Trade-off: non-root LAN deployments need router DNS forwarding to `<phone_ip>:5335` or custom-port clients. |
| **eMMC inode-preserving log truncation** | Save atomic `.1` snapshot, then truncate active `*.log` in place (`open(..., "w")`) keeping the last `1,000` lines. | `os.rename()` + unlink rotation or unbounded log growth. | Prevents flash wear on smartphone eMMC while keeping open daemon file descriptors writing to the same inode without signaling/restarting processes. |
| **Anti-CPU-burn `OmegaHTTPServer`** | Non-blocking `accept()` with exponential backoff (exits code `7` after 30 failures for supervisor recovery), `10 s` socket timeout, and 16-slot `BoundedSemaphore`. | Raw `ThreadingHTTPServer`. | Prevents Android/Termux Wi-Fi drops from triggering 100% CPU `accept4()` spin loops or unbounded thread exhaustion on 2–3 GB phones. |
