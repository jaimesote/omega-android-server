# Security Model & Hardening Architecture

Omega Server is designed as a **LAN-only, secure-by-default** home server control plane.

## 1. Threat Model & Core Guarantees

- **Zero Internet Exposure by Default:** Omega Server never modifies routers, never invokes UPnP/NAT-PMP, and never opens WAN ports. Remote access should go through an encrypted VPN such as WireGuard.
- **No Default Credentials & Unified PIN Validation:** Installations require a user-chosen PIN (minimum 6 characters, no leading/trailing whitespace or control characters — enforced identically in installer, CLI, and Hub Web UI), hashed with PBKDF2-HMAC-SHA256 (`200,000` iterations, random 16-byte salt) and protected by a persistent brute-force lockout (`auth.fails.json`, mode `0600`).
- **Loopback-Only Internal Backends:** All panel HTTP servers bind strictly to `127.0.0.1` and reject direct connections lacking a valid `X-Omega-Hub` provenance secret (`403 Forbidden`).

## 2. Hub SSO v2 & Anti-Spoofing

- In Caddy v2, `request_header -X-Omega-Hub` strips any client-supplied header before routing, while `header_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}` inside `reverse_proxy` sets the trusted provenance token without colliding with Caddy's delete-after-set ordering. In `python_tls`, `HubTLSProxyHandler` strips `X-Omega-Hub` and injects the secret read from `~/.config/omega-server/hub.key` (`0600`).
- Caddy runs with `admin off` so no local `:2019` admin API socket is exposed.
- If `hub.key` is missing or has group/world permissions (`mode & 0o077 != 0`), authentication **fails closed**.
- Browser sessions use an HMAC-SHA256 signed `__Host-omega_sess` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`) bound to:
  1. Key rotation epoch (`hub.key`) — running `omega-ctl rotate-hub-key` immediately invalidates every session.
  2. Reboot epoch — `/proc/sys/kernel/random/boot_id` when readable, or the SELinux-safe fallback below.
  3. Expiration timestamp (default 8 hours).
- Every state-changing request (`POST`/`DELETE`) validates both `Origin` (exact match to Hub origin) and `Sec-Fetch-Site` (`same-origin` / `none`) to block CSRF.

## 3. SELinux `boot_id` Fallback (No Constants, Fail-Closed)

On hardened Android builds where SELinux denies reading `/proc/sys/kernel/random/boot_id`:
- Omega Server creates `~/.local/state/omega-server/run/session_epoch.json` (`0600`) storing a 256-bit CSPRNG token (`secrets.token_hex(32)`) paired with the kernel's monotonic boot timestamp (`CLOCK_BOOTTIME`).
- If the device reboots (boot timestamp shifts beyond jitter tolerance), or if the file is missing or has open permissions (`mode & 0o077 != 0`), existing sessions are rejected (*fail-closed*). Static fallback identifiers are never used.

## 4. Real Cookie Isolation for AdGuard Home (RFC 6265)

Under RFC 6265, browser cookies are scoped by **host**, not by port. Serving AdGuard Home on `https://<lan_ip>:8444` alongside the Hub on `https://<lan_ip>:8443` would allow cookie cross-exposure between both apps.
- Therefore, AdGuard Home's HTTP admin interface binds strictly to `127.0.0.1:<admin_loopback_port>`.
- External LAN access is served only on a **separate HTTPS hostname** (default `https://adguard.omega.local:8444/`) with its own TLS certificate (`adguard.crt`) containing **ONLY `DNS:<admin_https_hostname>`** (no IP SANs), preventing TLS certificate confusion on bare IP Hub connections and reinforcing hostname isolation at the TLS layer.
- Both **Caddy v2** (`@adguard_host` + `request_header -X-Omega-Hub` + regex `Cookie` stripping of `__Host-omega_sess` only + `421` fallback) and **`python_tls`** (`AdGuardIsolatedHTTPSHandler`) enforce identical parity: strip `X-Omega-Hub` and `__Host-omega_sess` (preserving AdGuard's own `agh_session` cookie) and reject requests with any other `Host` header (`421 Misdirected Request`).

## 5. Input Validation & Process Safety

- **No `shell=True`:** All subprocess invocations use explicit `argv` lists.
- **Strict RFC1918 Scoping:** Hosts/WoL and Netwatch validate IPs and CIDR ranges against RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Path Traversal Defense:** Static assets and Ambient audio streaming normalize filenames and enforce strict parent-directory and extension allowlists.
- **Anti-CPU-Burn HTTP Server:** `OmegaHTTPServer` wraps non-blocking `accept()` backoff, bounded concurrency (`16` threads), and socket timeouts (`10 s`) to prevent 100% CPU loops on Android/Termux.
- **Safe Shutdown & Uninstall Verification:** Disabling a module stops its process and verifies zero surviving non-zombie PIDs before editing config. `uninstall.sh` executes `omega-ctl stop --no-manual-mark --verify-clean` and **aborts without deleting hooks or purging data** if clean shutdown cannot be guaranteed.

## 6. Reporting Security Issues

If you discover a vulnerability, please open a private security advisory on GitHub rather than posting exploit details in public issues.
