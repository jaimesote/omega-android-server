# Contributing to Omega Server

Thank you for your interest in contributing to Omega Server!

## Core Principles

1. **Zero mandatory external dependencies:** Keep core modules and web panels on Python 3.9+ stdlib and local assets (no external JS/CSS CDNs, no GPL Python bindings such as `telebot`).
2. **Non-root & honest metrics first:** Every feature must degrade gracefully without root and display `Not available` / `No disponible` instead of guessing blocked Android metrics.
3. **Security & privacy hygiene:**
   - Never commit secrets, personal IPs, MAC addresses, tokens, certificates, or local paths.
   - Never disable TLS certificate validation in code or tests.
   - Always enforce Hub SSO v2 (`enforce_hub_auth`) and CSRF checks (`hub_origin_ok`) on new web panels.
4. **Bilingual UI:** Add both English and Spanish strings for every user-facing UI or installer prompt.

## Running Checks Before Opening a PR

```bash
python3 -m compileall -q omega_server bin/omega-ctl installer tests
python3 -m unittest discover -s tests -t . -v
```
