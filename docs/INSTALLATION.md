# Installation & Deployment Guide

## 1. Requirements

- **Required:** Python `3.11+`, `Bash`, and the `openssl` CLI binary (`openssl-tool` package on Termux; `openssl` on Debian/Ubuntu/Alpine).
- **Recommended on Termux (Android):** `caddy`, `cronie`, `termux-api` (install companion apps from F-Droid alongside Termux).
- **Optional per module:** `mpv` or `ffmpeg` (`ffplay`) for Ambient server-speaker playback, `wireguard-tools` (`wg`), and the `AdGuardHome` binary.
- **No `pip` packages, no `sudo`, and no root required.**

---

## 2. Installing on Android (Termux from F-Droid)

> Always install **Termux**, **Termux:Boot**, **Termux:API**, and **Termux:Widget** from **F-Droid** (not Google Play, which carries outdated builds with incompatible signatures).

### Step 1 — Grant Android Permissions & Initialize Termux:Boot

1. Open **Termux** once and allow the Android 13/14 **Notifications** permission (`POST_NOTIFICATIONS`) so Termux's persistent wake-lock notification remains visible.
2. If you plan to serve audio files from shared storage or export backups to `/sdcard`, run `termux-setup-storage` and approve storage access.
3. **Required for auto-start on reboot:** Open the **Termux:Boot** app **at least once** after installing it from F-Droid, then close it. Android keeps newly installed apps in a "stopped" state and will not deliver `BOOT_COMPLETED` broadcasts until the app has been launched once.

### Step 2 — Install Packages & Clone Omega Server

```bash
# Non-interactive upgrade (keeps default Termux conffiles instead of pausing on dpkg prompts)
pkg update && pkg upgrade -y -o Dpkg::Options::="--force-confold"

# Minimal required packages (note: openssl-tool provides the `openssl` CLI binary)
pkg install -y python openssl-tool git

# Optional recommended packages:
pkg install -y caddy cronie mpv termux-api

git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server
./install.sh --lang en   # or --lang es
```

During installation the wizard will:
1. Detect your OS, Termux environment, LAN IP, root status, and `boot_id` readability.
2. Stop any existing instance safely if re-running on an already-configured host (preserving idempotent port allocation).
3. Let you choose a profile (`minimal`, `standard`, `full`) or explicit modules (`telegram_bot` and `adguard` remain opt-in unless their credentials or external binary are present).
4. Allocate conflict-free unprivileged ports (`1024–65535`, never `5353` for AdGuard DNS).
5. Prompt for your own Hub PIN (minimum 6 characters, no leading/trailing spaces, zero default credentials).
6. Generate an X.509 v3 SAN TLS certificate (`~/.local/share/omega-server/certs/omega-server.crt`).
7. Optionally write `~/.termux/boot/omega-server-boot.sh` and `~/.shortcuts/` Termux:Widget scripts using an explicit `$PREFIX/bin/bash` shebang and `PATH` export so Android's non-login boot environment executes them reliably.
8. Verify configuration and runtime health via `omega-ctl doctor`.

---

## 3. Trusting the Self-Signed SAN TLS Certificate

Omega Server **never** disables TLS or falls back to unencrypted LAN HTTP by default. To eliminate browser warnings securely on your LAN devices:

1. Copy `~/.local/share/omega-server/certs/omega-server.crt` (public certificate only — **never** copy `.key`) to your client device.
2. **Android:** Settings → Security → Encryption & Credentials → Install a certificate → CA certificate.
3. **iOS / macOS:** Open the `.crt` file → Install Profile → Certificate Trust Settings → Enable full trust.
4. **Linux / `curl`:** Use `curl --cacert ~/.local/share/omega-server/certs/omega-server.crt https://<lan_ip>:<hub_port>/`.

> **Android Browser Compatibility Note:** Use a full mobile browser (**Chrome**, **Firefox**, **Brave**, or **Privacy Browser** from F-Droid) when accessing self-signed LAN certificates. Bare **AOSP WebView** shells silently cancel self-signed certificates in `WebViewClient.onReceivedSslError` and display a blank white page unless the certificate is installed in the user CA trust store and permitted by the app's network security config.

---

## 4. Android Power, Background Survival & Scheduled Jobs (`cronie`)

- Disable Android Battery Optimization for both **Termux** and **Termux:Boot**.
- Keep `termux-wake-lock` active (invoked automatically by `omega-ctl boot`).
- On Android 12+, the OS **Phantom Process Killer** can terminate background child processes if too many run concurrently across the device. Choosing the `minimal` (3 processes) or `standard` (6 processes) profile keeps process count low.
- For 24/7 plugged-in phones, use a hardware charge limiter or OEM battery-protection mode to avoid cell swelling.

### Enabling Scheduled Supervision, Log Rotation & Watchers (`cronie`)

Start `crond` (inside Termux, add `crond` to your boot workflow or launch it once) and edit your user crontab with `crontab -e`:

```cron
# Ensure Termux / Linux user binaries are on PATH
PATH=/data/data/com.termux/files/usr/bin:/usr/local/bin:/usr/bin:/bin

# Every 5 minutes: single-instance health check, crash recovery & dedup
*/5 * * * * python3 "$HOME/omega-server/bin/omega-ctl" supervise >>"$HOME/.local/state/omega-server/logs/supervisor.log" 2>&1

# Every 15 minutes: run configured watchers (connectivity, cpu, energy, network, public_ip, daily_report)
# Note: daily_report respects modules.daily_report.enabled + schedule (sends at most once per day).
*/15 * * * * python3 "$HOME/omega-server/bin/omega-ctl" watch all >/dev/null 2>&1

# Hourly: sweep expired WireGuard guest peers
0 * * * * python3 "$HOME/omega-server/bin/omega-ctl" wg-sweep >/dev/null 2>&1

# Daily at 03:30: eMMC-friendly in-place log truncation (preserves open inodes)
30 3 * * * python3 "$HOME/omega-server/bin/omega-ctl" logrotate >/dev/null 2>&1
```

---

## 5. AdGuard Home Binary Setup & Non-Root DNS Notes

### Obtaining the `AdGuardHome` Binary on Termux

`AdGuardHome` is **not** packaged in Termux's `pkg` repository and is never bundled with Omega Server (GPL-3.0 upstream binary). To enable the `adguard` module:

1. Download the official release tarball matching your CPU architecture (`linux_arm64`, `linux_armv7`, or `linux_amd64`) from [AdGuardHome Releases](https://github.com/AdguardTeam/AdGuardHome/releases).
2. Extract the `AdGuardHome` executable into Omega Server's user data directory (or set `OMEGA_ADGUARD_BIN`):
   ```bash
   mkdir -p ~/.local/share/omega-server/bin
   cp /path/to/extracted/AdGuardHome ~/.local/share/omega-server/bin/AdGuardHome
   chmod +x ~/.local/share/omega-server/bin/AdGuardHome
   ./bin/omega-ctl modules --enable adguard
   ./bin/omega-ctl start adguard
   ./bin/omega-ctl adguard-status
   ```
   When the `AdGuardHome` binary is absent, the installer leaves `adguard` disabled by default rather than exposing a broken card.

### Non-Root DNS Port & Isolated `.local` Hostname

- **DNS Port:** Without root, processes cannot bind port `53`. Omega Server defaults AdGuard DNS to port **`5335`** (`1024–65535`) and **explicitly blocks port `5353`** to avoid colliding with mDNS (Avahi / Android NSD).
  - Standard DHCP clients query port `53`. Without root, configure your router/firewall (`dnsmasq` upstream or DNAT rule) to forward LAN DNS queries to `<phone_lan_ip>:5335`, or point DoH/DoT/custom-port clients directly to AdGuard.
  - With root and `use_root: true` in `config.json`, port `53` is allowed.
- **Isolated HTTPS Admin Origin (`adguard.omega.local:8444`):** AdGuard's web admin panel binds strictly to `127.0.0.1` and is published only over a separate HTTPS hostname (RFC 6265 cookie isolation — see [`docs/SECURITY.md`](SECURITY.md)).
  - Because non-root Android devices cannot edit `/etc/hosts`, map `adguard.omega.local` → `<phone_lan_ip>` in your LAN router's local DNS table, or access AdGuard directly over an SSH tunnel (`ssh -L 3000:127.0.0.1:3000 <user>@<phone_lan_ip>`).

---

## 6. Deploying on Linux (`systemd`)

### User-Level `systemd` Service

A ready-to-use user unit is provided in [`contrib/systemd/omega-server.service`](../contrib/systemd/omega-server.service):

```bash
# 1. Run the installer once first (creates config, PIN, keys, and SAN TLS cert)
./install.sh --lang en

# 2. Install and enable the user-level systemd service
mkdir -p ~/.config/systemd/user
cp contrib/systemd/omega-server.service ~/.config/systemd/user/
# BEFORE enabling, edit the copy for non-default paths. Replace %h/omega-server
# in WorkingDirectory, OMEGA_REPO_DIR and all three Exec* lines. Set
# OMEGA_CONFIG_DIR, OMEGA_DATA_DIR and OMEGA_STATE_DIR to the install paths.
systemctl --user daemon-reload
systemctl --user enable --now omega-server.service

# Optional: allow user services to survive logout / start at boot
loginctl enable-linger "$USER"
```

---

## 7. Updating, Restoring & Uninstalling Safely

```bash
# From 1.0.1 onward, --pull requires this Git checkout/worktree; after a
# fast-forward the updated CLI regenerates files and runs doctor in a fresh process.
./bin/omega-ctl update --pull --restart

# Regenerate artifacts & restart WITHOUT pulling from Git (e.g. local checkout or offline)
./bin/omega-ctl update --restart

# Create a secret-free local backup (mode 0600) or dry-run restore
./bin/omega-ctl backup
./bin/omega-ctl restore "$HOME/.local/share/omega-server/backups/NAME.tar.gz" --dry-run

# Before uninstalling: remove any manual crontab entries (`crontab -e`) and stop systemd if used
# (uninstall.sh also disables/removes ~/.config/systemd/user/omega-server.service if present)
systemctl --user disable --now omega-server.service 2>/dev/null || true

# Safe uninstall (stops all instance processes + orphans, removes Termux/systemd hooks,
# sets ops.supervisor_enabled=false + uninstalled.flag so cron won't relaunch, PRESERVES config & data)
./uninstall.sh

# Complete removal including config, data, and state directories
./uninstall.sh --purge-data
```

### Maintenance boundaries (1.0.1)

- Run restore with services and periodic jobs stopped. `--dry-run` reads regular files,
  checks destinations, duplicates, JSON syntax and the main config schema. It does not
  test credentials, external YAML, disk capacity or service startup. Limits: 1,024 entries,
  20 MiB per file, 64 MiB total. Live restore saves overwritten files (possibly including
  secrets) in a private local archive and rolls back on write errors. Keep that archive
  private. This is not a crash-proof transaction or a complete system backup.
- `supervise` exits nonzero on reported errors. Adjust the cron log path for custom
  state directories. Rotation keeps a binary `.1` snapshot, preserves the active inode
  and caps the retained tail by both lines and bytes (a long line can be split).
  Rotation defers if it detects a concurrent append; writes racing the final in-place
  rewrite can still be lost. Pause writers for lossless archival.
- Purge accepts only canonical Omega directories under the matching XDG roots.
  Review custom directories manually; never point them at shared data.
