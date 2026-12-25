# Configuration Examples

These templates illustrate the sanitized runtime configuration files stored outside the repository under your XDG configuration directory (`~/.config/omega-server/`, or `$OMEGA_CONFIG_DIR` when overridden).

Normally you do **not** need to copy these manually — `./install.sh` generates `config.json` and `.env` automatically with strict permissions. Use these examples when pre-provisioning a host or inspecting supported schema keys.

## Target Paths & Permissions

| Template | Target Runtime Path | Required Mode | Purpose |
| :--- | :--- | :---: | :--- |
| [`config.example.json`](config.example.json) | `~/.config/omega-server/config.json` | `0600` | Main server, network, security, module, watcher, and ops configuration (`schema_version: 1`). |
| [`env.example`](env.example) | `~/.config/omega-server/.env` | `0600` | Optional `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` secrets loaded via Python stdlib. |
| [`hosts.example.json`](hosts.example.json) | `~/.config/omega-server/hosts.json` | `0600` | Pre-populated RFC1918 LAN hosts for Wake-on-LAN and reachability probes. |
| [`wireguard.example.json`](wireguard.example.json) | `~/.config/omega-server/wireguard.json` | `0600` | WireGuard peer store (`schema_version: 2`, safe `apply_to_interface: false` default). |

## Copying Safely

```bash
mkdir -p ~/.config/omega-server && chmod 700 ~/.config/omega-server
cp examples/config.example.json ~/.config/omega-server/config.json
cp examples/env.example ~/.config/omega-server/.env
chmod 600 ~/.config/omega-server/config.json ~/.config/omega-server/.env
```

> **Security note:** Never store populated runtime configs, private keys, or `.env` files inside the repository directory. Always enforce `0600` owner-only permissions on configuration and secret files.
