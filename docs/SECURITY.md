# Security Model & Hardening Architecture

Omega Server is designed as a **LAN-only, secure-by-default** home server control plane with zero mandatory third-party packages and strict fail-closed authentication.

---

## 1. Threat Model & Core Guarantees

- **Zero Internet Exposure by Default:** Omega Server never modifies routers, never invokes UPnP/NAT-PMP, never enables ADB over TCP, and never opens WAN ports. Remote access should go through an encrypted VPN such as WireGuard.
- **No Default Credentials & Unified PIN Validation:** Installations require a user-chosen PIN (minimum 6 characters, no leading/trailing whitespace or control characters — enforced identically in the installer, CLI, and Hub Web UI), hashed with **PBKDF2-HMAC-SHA256** (`200,000` iterations, random 16-byte salt).
- **Persistent Exponential PIN Lockout Backoff:** Failed login attempts are tracked atomically in `~/.config/omega-server/auth.fails.json` (`0600`). After `pin_max_attempts` consecutive failures (default `5`), logins are locked using escalating multipliers (`1×`, `2×`, `5×`, `15×`, `60×` of `pin_lockout_seconds`, i.e., `60 s → 120 s → 300 s → 900 s → 3600 s`, capped at 1 hour), persisting across process restarts via `lockout_strikes` and resetting only upon a valid PIN.
- **Loopback-Only Internal Backends:** All panel HTTP servers bind strictly to `127.0.0.1` and reject direct requests lacking a valid `X-Omega-Hub` provenance secret (`403 Forbidden`).

---

## 2. Hub SSO v2, Anti-Spoofing, CSRF & Browser Headers

- **Trusted Provenance Injection (`X-Omega-Hub`):**
  - In **Caddy v2**, `request_header -X-Omega-Hub` strips any client-supplied header before routing, while `header_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}` inside `reverse_proxy` injects the trusted token. Caddy runs with `admin off` so no `:2019` local admin socket is exposed.
  - In **`python_tls`**, `HubTLSProxyHandler` strips `X-Omega-Hub` and injects the provenance secret read from `~/.config/omega-server/hub.key` (`0600`).
  - If `hub.key` is missing or has group/world permissions (`mode & 0o077 != 0`), authentication **fails closed**.
- **Stateless Signed Session Cookie:** Browser sessions use an HMAC-SHA256 signed `__Host-omega_sess` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`) bound to:
  1. Key rotation epoch (`hub.key`) — `omega-ctl rotate-hub-key` immediately invalidates every active session and restarts/reloads `hub` automatically (unless `--no-restart` is specified).
  2. Reboot epoch — `/proc/sys/kernel/random/boot_id` when readable, or the SELinux-safe fallback below.
  3. Expiration timestamp (default `8` hours).
- **CSRF Defense (`POST`, `PUT`, `DELETE`):** Every state-changing endpoint (`POST`, `PUT`, `DELETE`) validates both `Origin` (rejecting missing or `null` origins) and `Sec-Fetch-Site` (`same-origin` or `none`).
  - **Loopback `localhost` Origin Handling:** `allowed_hub_origins()` aligns allowed origins with the Hub TLS certificate's SANs — accepting `https://<lan_ip>:<hub_port>`, `https://localhost:<hub_port>`, and `https://127.0.0.1:<hub_port>` (or the exact single origin specified in `OMEGA_HUB_ORIGIN` when overridden).
- **Defense-in-Depth HTTP Security Headers:** Responses enforce strict self-origin `Content-Security-Policy` (`default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`), `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

---

## 3. SELinux `boot_id` Fallback (No Constants, Fail-Closed)

On hardened Android builds where SELinux denies reading `/proc/sys/kernel/random/boot_id`:
- Omega Server creates `~/.local/state/omega-server/run/session_epoch.json` (`0600`) storing a 256-bit CSPRNG token (`secrets.token_hex(32)`) paired with the kernel's monotonic boot timestamp (`CLOCK_BOOTTIME`).
- If the device reboots (monotonic clock resets or wall-boot anchor shifts beyond `15 s` jitter tolerance), the epoch rotates immediately and prior tokens fail validation.
- If `session_epoch.json` is missing, corrupt, or has open permissions (`mode & 0o077 != 0`), token verification **fails closed**. Static fallback identifiers are never used.

---

## 4. Real Cookie Isolation for AdGuard Home (RFC 6265)

Under RFC 6265, browser cookies are scoped by **host**, not by port. Serving AdGuard Home on `https://<lan_ip>:8444` alongside the Hub on `https://<lan_ip>:8443` would expose cookies across both applications.
- AdGuard Home's HTTP admin UI binds strictly to `127.0.0.1:<admin_loopback_port>`.
- External LAN access is published exclusively on a **separate HTTPS hostname** (default `https://adguard.omega.local:8444/`) with its own TLS certificate (`adguard.crt`) containing **only `DNS:<admin_https_hostname>`** (no IP SANs), preventing TLS certificate selection overlap on bare-IP Hub connections.
- Both **Caddy v2** and **`python_tls`** enforce identical parity: reject any mismatched `Host` header with `421 Misdirected Request`, strip `X-Omega-Hub` and `__Host-omega_sess`, and preserve AdGuard's own `agh_session` cookie.

---

## 5. Local Self-Signed SAN Certificates & Trust-Store Caveat

Omega Server generates self-signed X.509 v3 SAN certificates (`omega-server.crt`, `adguard.crt`) via OpenSSL with `basicConstraints = critical,CA:TRUE,pathlen:0`, `extendedKeyUsage = serverAuth`, and `0600` private keys.
- **Why `CA:TRUE, pathlen:0`:** Marking the self-signed certificate as a path-length-0 root allows Android, iOS, macOS, Linux trust stores, and Python's strict `ssl.CERT_REQUIRED` verifier to import and validate a single `.crt` file cleanly without deploying a separate multi-file intermediate CA hierarchy.
- **Trust-Store Security Boundary:** Because a `CA:TRUE` certificate installed in a client OS trust store is trusted by that client for certificate validation:
  1. **Never** copy `omega-server.key` or `adguard.key` (`0600`) off the Omega Server host.
  2. Only import `omega-server.crt` into personal devices on your private LAN that you own and control.
  3. `pathlen:0` prevents any subordinate CA chaining, and rotating or replacing the host keypair lets you remove the old `.crt` cleanly from client trust stores.

---

## 6. Backup Hygiene, Input Validation & Process Safety

- **Secret-Free `0600` Backups by Default:** `omega-ctl backup` creates owner-only (`0600`) `.tar.gz` archives (preserving `config/` and `data/speedtest_history.json`) and excludes sensitive/host-specific files by default: `hub.key`, `auth.json`, `auth.fails.json`, `.env`, `wireguard.json`, `Caddyfile` (host-specific reverse-proxy & TLS config referencing `{env.OMEGA_HUB_PROVENANCE}` at runtime), `AdGuardHome.yaml*` (may contain admin password hashes), and any `*.key` / `*.pem` files. Pass `--include-secrets` only when storing encrypted offline archives. `omega-ctl restore` restricts members to regular files under `config/` (`0600`) or `data/` (`0644`), caps file size at `20 MiB`, blocks path traversal (`..` / absolute paths / symlinks / hardlinks / devices), and creates a pre-restore safety snapshot.
- **No `shell=True`:** Every subprocess call passes explicit `argv` lists.
- **Strict RFC1918 Scoping:** Hosts/WoL and Netwatch restrict target IPs and CIDR ranges to RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Path Traversal Defense:** Static asset serving and Ambient audio streaming normalize filenames and enforce strict parent-directory and extension allowlists.
- **Anti-CPU-Burn HTTP Server:** `OmegaHTTPServer` combines non-blocking `accept()` backoff, bounded concurrency (`16` threads), and `10 s` socket timeouts to prevent 100% CPU loops on Android/Termux Wi-Fi transitions.
- **Verified Shutdown & Uninstall:** Disabling a module stops its process and verifies zero surviving non-zombie PIDs before saving config. `uninstall.sh` runs `omega-ctl stop --no-manual-mark --verify-clean` and **aborts without deleting hooks or purging data** if clean shutdown cannot be verified.

---

## 7. Reporting Security Issues

If you discover a security vulnerability, please open a private security advisory on GitHub rather than posting exploit details in public issues.
