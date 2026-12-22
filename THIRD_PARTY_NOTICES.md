# Third-Party Software & License Verification Notices

> **Omega Server License Status:** Provisional **MIT License** (`LICENSE`), conditioned on final rights confirmation of code adapted from the author's original `Omega` repository.  
> **Omega Server Runtime Dependencies:** **0 mandatory third-party `pip` packages** and **0 external CDN resources**. All Python code in M1–M2 relies exclusively on the Python 3 standard library.

---

## Verified External Tools & Runtime Components (Official Upstream Sources)

None of the binaries below are bundled or redistributed inside this repository; they are external tools provided by the host OS / Termux package manager or downloaded separately by the user if optional modules are enabled.

| Component | Target Version(s) | Official SPDX License | Official Upstream Source | Scope in Omega Server |
| :--- | :--- | :--- | :--- | :--- |
| **Python (CPython)** | 3.10 – 3.14 (tested on 3.14.4) | `PSF-2.0` | `https://github.com/python/cpython/blob/main/LICENSE` | Core runtime (M1+) |
| **Caddy** | v2.x | `Apache-2.0` | `https://github.com/caddyserver/caddy/blob/master/LICENSE` | Primary HTTPS reverse proxy (M2+) |
| **OpenSSL** | 3.x (tested on 3.5.5) | `Apache-2.0` | `https://github.com/openssl/openssl/blob/master/LICENSE.txt` | Local X.509 SAN TLS certificate generation (M1+) |
| **curl** | 8.x (tested on 8.18.0) | `curl` (MIT/X-style permissive) | `https://github.com/curl/curl/blob/master/COPYING` | Optional CLI/health checks |
| **cronie** | 1.x | `GPL-2.0-or-later` (with ISC Vixie portions) | `https://github.com/cronie-crond/cronie/blob/master/COPYING` | Scheduled supervision & log rotation (M2/M5) |
| **util-linux** (`flock`) | 2.x | `GPL-2.0-or-later` (mixed LGPL/BSD/MIT utils) | `https://github.com/util-linux/util-linux/blob/master/COPYING` | Cross-process locking on Unix |
| **Termux App** | F-Droid releases | `GPL-3.0-only` (with Apache-2.0/MIT portions) | `https://github.com/termux/termux-app/blob/master/LICENSE.md` | Android Linux runtime (external) |
| **Termux:Boot** | F-Droid releases | `GPL-3.0-or-later` | `https://github.com/termux/termux-boot/blob/master/LICENSE.md` | Android boot trigger (external, M5) |
| **Termux:API** | F-Droid releases | `GPL-3.0-or-later` | `https://github.com/termux/termux-api/blob/master/LICENSE.md` | Non-root Android battery API (external) |
| **OpenSSH** *(future M3/M4)* | 9.x / 10.x | `BSD-2-Clause` / `BSD-3-Clause` / `ISC` | `https://github.com/openssh/openssh-portable/blob/master/LICENCE` | Optional SSH client for Hosts / NetWatch / WireGuard |
| **AdGuard Home** *(future M4)* | v0.107.x | `GPL-3.0-only` | `https://github.com/AdguardTeam/AdGuardHome/blob/master/LICENSE.txt` | Optional external DNS server (never bundled) |
| **mpv** *(future M4)* | 0.38+ | `GPL-2.0-or-later` / `LGPL-2.1-or-later` | `https://github.com/mpv-player/mpv/blob/master/LICENSE.GPL` | Optional external audio player (never bundled) |

---

## Explicitly Excluded Dependencies (License Hygiene)

- **`pyTelegramBotAPI` (`telebot`):** Licensed under **GPL-3.0** (`https://pypi.org/project/pyTelegramBotAPI/`). **Not used** in Omega Server; future M4 Telegram integration will use pure Python stdlib HTTPS (`urllib.request`).
- **`qrcodejs` (CDN):** **Not loaded from external CDNs**; future M4 QR generation will run offline locally.
