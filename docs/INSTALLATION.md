# Installation & Deployment Guide / Guía de Instalación

## 1. Requirements

- **Required:** Python `3.9+` and `openssl` (for SAN TLS certificate generation).
- **Recommended on Termux (Android):** `caddy`, `cronie`, `termux-api` (installed via F-Droid alongside Termux & Termux:Boot).
- **Optional per module:** `mpv` (server speaker playback for Ambient), `wireguard-tools` (`wg`), `AdGuardHome` binary.
- **No `pip` packages, no `sudo`, and no root required.**

## 2. Installing on Android (Termux from F-Droid)

> Always install Termux, Termux:Boot, Termux:API, and Termux:Widget from **F-Droid** (not Google Play, which carries outdated builds).

```bash
pkg update && pkg upgrade -y
pkg install -y python openssl git
# Optional recommended packages:
pkg install -y caddy cronie mpv termux-api

git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server
./install.sh --lang es   # or --lang en
```

During installation the wizard will:
1. Detect your device OS, Termux environment, LAN IP, root status, and `boot_id` readability.
2. Let you choose a profile (`minimal`, `standard`, `full`) or specific modules.
3. Allocate conflict-free unprivileged ports (`>= 1024`, never `5353` for AdGuard DNS).
4. Prompt you to create your own Hub PIN (no default credentials).
5. Generate an X.509 v3 SAN TLS certificate (`~/.local/share/omega-server/certs/omega-server.crt`).
6. Optionally create `~/.termux/boot/omega-server-boot.sh` and Termux:Widget shortcuts in `~/.shortcuts/`.
7. Verify health via `omega-ctl doctor`.

## 3. Trusting the Self-Signed SAN TLS Certificate

Omega Server **never** disables TLS or falls back to unencrypted LAN HTTP by default. To eliminate browser warnings securely on your LAN devices:

1. Copy `~/.local/share/omega-server/certs/omega-server.crt` (public certificate only — **never** `.key`) to your client device.
2. **Android:** Settings → Security → Encryption & Credentials → Install a certificate → CA certificate.
3. **iOS / macOS:** Open the `.crt` file → Install Profile → Certificate Trust Settings → Enable full trust.
4. **Linux / curl:** Use `curl --cacert ~/.local/share/omega-server/certs/omega-server.crt https://<lan_ip>:<hub_port>/`.

## 4. Android Power & Background Survival Notes

- Disable Android Battery Optimization for **Termux** and **Termux:Boot**.
- Keep `termux-wake-lock` active (handled automatically by `omega-ctl boot`).
- On Android 12+, the OS **Phantom Process Killer** can terminate background child processes if too many run concurrently. Enabling only the modules you need (`minimal` or `standard` profile) keeps the process count minimal.
- To prevent battery swelling on 24/7 plugged-in phones, use a hardware charge limiter or rooted charging controller if available (never disable battery protections).

## 5. Non-Root AdGuard Home DNS Limitations

Without root on Android/Linux, unprivileged processes cannot bind port `53`.
- Omega Server defaults AdGuard DNS to port **`5335`** (configurable `1024–65535`) and **explicitly blocks port `5353`** because `5353/UDP` conflicts with mDNS (Avahi / Android NSD).
- Standard home routers and OS Wi-Fi settings normally send DNS queries to port `53`. Without root you must either:
  - Forward LAN DNS traffic to `<phone_lan_ip>:5335` on a capable router/firewall, or
  - Point clients that support custom DNS ports / DoH / DoT directly to AdGuard.
- If you run with root and explicitly enable `use_root: true`, port `53` is permitted.
- Regardless of root mode, AdGuard's web admin panel binds **only to `127.0.0.1`** and is exposed exclusively over an independent HTTPS hostname (default `https://adguard.omega.local:8444/`). Add a local hosts/DNS entry pointing `adguard.omega.local` to your Omega Server LAN IP so browsers isolate AdGuard cookies from Hub SSO cookies (RFC 6265).

## 6. Updating and Uninstalling Safely

```bash
# Safe update (creates pre-update config backup, preserves all user data/certs/secrets)
./bin/omega-ctl update --restart

# Safe uninstall (stops services, removes Termux:Boot/Widget hooks, PRESERVES config & data)
./uninstall.sh

# Complete removal including config, data, and state directories
./uninstall.sh --purge-data
```
