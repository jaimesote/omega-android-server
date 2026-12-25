# Third-Party Software & License Notices

> **Omega Server License:** **MIT License** — see [`LICENSE`](LICENSE). Copyright (c) 2026 jaimesote.
>
> **Omega Server Runtime Dependencies:** **0 third-party `pip` packages** and **0 external CDN resources**. All `v1.0.0` core services, web panels (10 modules), and background watchers (6 jobs) run exclusively on the Python 3.11+ standard library and local vanilla static assets, relying only on host system tools (`Python 3.11+`, `Bash`, and `OpenSSL`).

---

## Optional External Tools & Runtime Components (Official Upstream Sources)

None of the binaries below are bundled or redistributed inside this repository. They are external system tools provided by the host OS / Termux package manager or downloaded separately by the user when enabling optional integrations.

| Component | Target Version(s) | Official SPDX License | Official Upstream Source | Scope in Omega Server (`v1.0.0`) |
| :--- | :--- | :--- | :--- | :--- |
| **Python (CPython)** | 3.11 – 3.14 | `PSF-2.0` | `https://github.com/python/cpython/blob/main/LICENSE` | Required core runtime (all modules, CLI, installer) |
| **GNU Bash** | 5.x | `GPL-3.0-or-later` | `https://git.savannah.gnu.org/cgit/bash.git/tree/COPYING` | Required host shell for `install.sh`, `uninstall.sh`, and Termux helper scripts |
| **OpenSSL** (`openssl-tool` on Termux) | 3.x / 4.x | `Apache-2.0` | `https://github.com/openssl/openssl/blob/master/LICENSE.txt` | Required CLI for local X.509 v3 SAN TLS certificate & X25519 key generation |
| **Caddy** | v2.6.2+ | `Apache-2.0` | `https://github.com/caddyserver/caddy/blob/master/LICENSE` | Optional primary HTTPS reverse proxy (fallback: built-in `python_tls`) |
| **cronie** | 1.x | `GPL-2.0-or-later` (with ISC Vixie portions) | `https://github.com/cronie-crond/cronie/blob/master/COPYING` | Optional scheduled supervision, log rotation & watchers |
| **util-linux** (`flock`) | 2.x | `GPL-2.0-or-later` (mixed LGPL/BSD/MIT utils) | `https://github.com/util-linux/util-linux/blob/master/COPYING` | Cross-process file locking on Unix |
| **curl** | 8.x | `curl` (MIT/X-style permissive) | `https://github.com/curl/curl/blob/master/COPYING` | Optional CLI health checks |
| **Termux App** | F-Droid releases | `GPL-3.0-only` (with Apache-2.0/MIT portions) | `https://github.com/termux/termux-app/blob/master/LICENSE.md` | Android Linux user-space runtime (external) |
| **Termux:Boot** | F-Droid releases | `GPL-3.0-or-later` | `https://github.com/termux/termux-boot/blob/master/LICENSE.md` | Optional Android boot trigger (external) |
| **Termux:API** | F-Droid releases | `GPL-3.0-or-later` | `https://github.com/termux/termux-api/blob/master/LICENSE.md` | Optional non-root Android battery & media API (external) |
| **Termux:Widget** | F-Droid releases | `GPL-3.0-or-later` | `https://github.com/termux/termux-widget/blob/master/LICENSE.md` | Optional Android home-screen shortcut launcher (external) |
| **OpenSSH** | 9.x / 10.x | `BSD-2-Clause` / `BSD-3-Clause` / `ISC` | `https://github.com/openssh/openssh-portable/blob/master/LICENCE` | Optional SSH tunneling & remote management |
| **AdGuard Home** | v0.107.x | `GPL-3.0-only` | `https://github.com/AdguardTeam/AdGuardHome/blob/master/LICENSE.txt` | Optional external DNS blocker binary (never bundled) |
| **wireguard-tools** (`wg`) | 1.x | `GPL-2.0-only` | `https://git.zx2c4.com/wireguard-tools/tree/COPYING` | Optional external CLI for WireGuard keygen & `local_interface` sync (never bundled) |
| **mpv** | 0.38+ | `GPL-2.0-or-later` / `LGPL-2.1-or-later` | `https://github.com/mpv-player/mpv/blob/master/LICENSE.GPL` | Optional external audio player for server speaker playback (never bundled) |
| **FFmpeg** (`ffmpeg` / `ffplay`) | 6.x / 7.x | `LGPL-2.1-or-later` / `GPL-2.0-or-later` | `https://git.ffmpeg.org/gitweb/ffmpeg.git/blob/HEAD:/LICENSE.md` | Optional external media player fallback (`ffplay`, never bundled) |

---

## Explicitly Excluded Dependencies (License & Offline Hygiene)

- **`pyTelegramBotAPI` (`telebot`):** Licensed under **GPL-3.0** (`https://pypi.org/project/pyTelegramBotAPI/`). **Not used** in Omega Server; `omega_server/modules/telegram_bot` implements HTTPS long-polling directly with Python's standard library (`urllib.request`).
- **`qrcodejs` (external CDN):** **Not loaded from external CDNs**; `omega_server/core/qrcode_svg.py` generates WireGuard QR codes completely offline as local inline SVG.
