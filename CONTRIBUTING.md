# Contributing to Omega Server

Thank you for your interest in contributing to Omega Server!

## Core Principles

1. **Zero third-party Python or frontend dependencies:** Keep core modules, web panels, and background watchers on the Python 3.11+ standard library and local vanilla assets (no external JS/CSS CDNs, no `pip` dependencies, and no GPL Python bindings such as `telebot`; only host system tools such as `Bash` and `OpenSSL` are required).
2. **Non-root & honest metrics first:** Every feature must degrade gracefully without root and display `Not available` / `No disponible` instead of fabricating OS/SELinux-blocked metrics.
3. **Security & privacy hygiene:**
   - Never commit secrets, personal IPs, MAC addresses, tokens, certificates, or local paths.
   - Never disable TLS certificate validation in code or tests.
   - Always enforce Hub SSO v2 (`enforce_hub_auth`) and CSRF checks (`hub_origin_ok` on `POST`/`PUT`/`DELETE`) on new web panels.
4. **Bilingual UI:** Add both English and Spanish strings for every user-facing UI or installer prompt.

## Running Checks Before Opening a PR

Run the exact CI verification suite locally before submitting a pull request:

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

If `caddy` v2.6.2+ is installed on your `PATH`, the test suite automatically executes the real Caddy v2 parity test (`test_m8_full_parity_real_caddy_2_6_2`) in addition to the built-in `python_tls` suite.
