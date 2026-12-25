"""Configuration, XDG path resolution, schema validation, atomic JSON I/O, and stdlib .env loader."""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from omega_server.core.network import is_private_lan_ip

SCHEMA_VERSION = 1

_ADGUARD_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "server_name": "Omega Server",
    "language": "en",
    "network": {
        "lan_ip": "127.0.0.1",
        "lan_subnet": "",
        "gateway": "",
        "wifi_interface": "wlan0",
        "hub_port": 8443,
        "hub_proxy_engine": "auto",  # "auto" | "caddy" | "python_tls"
        "tls_mode": "custom_cert",   # "custom_cert" | "caddy_local"
        "tls_cert": "",
        "tls_key": "",
        "bind_backends_host": "127.0.0.1",
    },
    "security": {
        "hub_sso_enabled": True,
        "session_ttl_hours": 8,
        "pin_min_length": 6,
        "pin_max_attempts": 5,
        "pin_lockout_seconds": 60,
        "allow_insecure_http_lan": False,
    },
    "modules": {
        "hub": {"enabled": True, "port": 8443},
        "services": {"enabled": True, "port": 8080},
        "monitor": {"enabled": True, "port": 8090},
        # Optional module config slots (safe-by-default: disabled until enabled by profile/user)
        "hosts": {"enabled": False, "port": 8085},
        "netwatch": {"enabled": False, "port": 8097},
        "speedtest": {"enabled": False, "port": 8099},
        "wireguard": {"enabled": False, "port": 8086},
        "ambient": {"enabled": False, "port": 8098},
        "adguard": {
            "enabled": False,
            "admin_loopback_port": 3000,
            "admin_https_port": 8444,
            "admin_https_hostname": "adguard.omega.local",
            "dns_port": 5335,
            "use_root": False,
        },
        "telegram_bot": {"enabled": False, "allowed_user_ids": []},
        "watcher_energy": {"enabled": False, "interval_s": 5},
        "watcher_connectivity": {"enabled": False, "interval_s": 15},
        "watcher_network": {"enabled": False, "interval_s": 10},
        "watcher_public_ip": {"enabled": False, "interval_s": 300},
        "watcher_cpu": {"enabled": False, "interval_s": 30},
        "daily_report": {"enabled": False, "schedule": "30 12 * * *"},
    },
    "ops": {
        "supervisor_enabled": True,
        "cpu_panel_threshold_pct": 85.0,
        "cpu_panel_streaks": 3,
        "cpu_panel_max_kills_per_hour": 3,
        "log_max_bytes": 5 * 1024 * 1024,
        "log_keep_lines": 1000,
    },
}


@dataclass(frozen=True)
class OmegaPaths:
    """Resolved filesystem paths separating immutable repo code from runtime state."""

    repo_dir: Path
    config_dir: Path
    data_dir: Path
    state_dir: Path

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def auth_file(self) -> Path:
        return self.config_dir / "auth.json"

    @property
    def auth_fails_file(self) -> Path:
        return self.config_dir / "auth.fails.json"

    @property
    def hub_key_file(self) -> Path:
        return self.config_dir / "hub.key"

    @property
    def env_file(self) -> Path:
        return self.config_dir / ".env"

    @property
    def caddyfile(self) -> Path:
        return self.config_dir / "Caddyfile"

    @property
    def hub_www_dir(self) -> Path:
        return self.data_dir / "hub_www"

    @property
    def certs_dir(self) -> Path:
        return self.data_dir / "certs"

    @property
    def logs_dir(self) -> Path:
        return self.state_dir / "logs"

    @property
    def run_dir(self) -> Path:
        return self.state_dir / "run"

    @property
    def session_epoch_file(self) -> Path:
        return self.run_dir / "session_epoch.json"

    @property
    def stops_dir(self) -> Path:
        return self.state_dir / "stops"

    def ensure_dirs(self) -> None:
        """Create runtime directories with owner-only permissions (0700)."""
        for d in (
            self.config_dir,
            self.data_dir,
            self.state_dir,
            self.hub_www_dir,
            self.certs_dir,
            self.logs_dir,
            self.run_dir,
            self.stops_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(d, 0o700)
                except OSError:
                    pass


def resolve_paths(
    *,
    repo_dir: Path | str | None = None,
    config_dir: Path | str | None = None,
    data_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
    environ: dict[str, str] | None = None,
) -> OmegaPaths:
    """Resolve XDG-compliant runtime paths with explicit environment overrides."""
    env = os.environ if environ is None else environ
    home = Path(env.get("HOME") or Path.home()).expanduser()

    resolved_repo = (
        Path(repo_dir).expanduser().resolve()
        if repo_dir is not None
        else Path(env.get("OMEGA_REPO_DIR") or Path(__file__).resolve().parents[2]).expanduser().resolve()
    )

    xdg_config = Path(env.get("XDG_CONFIG_HOME") or (home / ".config")).expanduser()
    xdg_data = Path(env.get("XDG_DATA_HOME") or (home / ".local" / "share")).expanduser()
    xdg_state = Path(env.get("XDG_STATE_HOME") or (home / ".local" / "state")).expanduser()

    resolved_config = Path(config_dir or env.get("OMEGA_CONFIG_DIR") or (xdg_config / "omega-server")).expanduser()
    resolved_data = Path(data_dir or env.get("OMEGA_DATA_DIR") or (xdg_data / "omega-server")).expanduser()
    resolved_state = Path(state_dir or env.get("OMEGA_STATE_DIR") or (xdg_state / "omega-server")).expanduser()

    return OmegaPaths(
        repo_dir=resolved_repo,
        config_dir=resolved_config,
        data_dir=resolved_data,
        state_dir=resolved_state,
    )


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _is_valid_adguard_hostname(raw_host: Any) -> bool:
    if not isinstance(raw_host, str):
        return False
    if not raw_host or raw_host != raw_host.strip():
        return False
    if len(raw_host) > 253 or not _ADGUARD_HOSTNAME_RE.fullmatch(raw_host):
        return False
    low = raw_host.lower()
    if low in ("localhost", "127.0.0.1"):
        return False
    try:
        ipaddress.ip_address(raw_host)
        return False
    except ValueError:
        pass
    return True


def validate_config(cfg: dict[str, Any]) -> list[str]:
    """Validate configuration invariants; returns list of human-readable errors (empty = valid)."""
    errors: list[str] = []
    if not isinstance(cfg, dict):
        return ["Configuration must be a JSON object."]

    net = cfg.get("network") or {}
    raw_lan_ip = net.get("lan_ip")
    lan_ip_ok = False
    if isinstance(raw_lan_ip, str) and raw_lan_ip and raw_lan_ip == raw_lan_ip.strip():
        try:
            ip_obj = ipaddress.IPv4Address(raw_lan_ip)
            if str(ip_obj) == raw_lan_ip and (is_private_lan_ip(raw_lan_ip) or raw_lan_ip == "127.0.0.1"):
                lan_ip_ok = True
        except ValueError:
            lan_ip_ok = False
    if not lan_ip_ok:
        errors.append("network.lan_ip must be a valid RFC1918 private IPv4 address or 127.0.0.1.")

    hub_port = net.get("hub_port")
    if not isinstance(hub_port, int) or not (1024 <= hub_port <= 65535):
        errors.append("network.hub_port must be an unprivileged TCP port (1024-65535).")

    engine = net.get("hub_proxy_engine", "auto")
    if engine not in ("auto", "caddy", "python_tls"):
        errors.append(f"Invalid network.hub_proxy_engine: {engine!r}")

    bind_host = str(net.get("bind_backends_host") or "127.0.0.1")
    if bind_host not in ("127.0.0.1", "::1", "localhost"):
        errors.append("network.bind_backends_host must be loopback (127.0.0.1).")

    sec = cfg.get("security")
    if sec is not None and not isinstance(sec, dict):
        errors.append("security must be a JSON object.")
    elif isinstance(sec, dict):
        if sec.get("hub_sso_enabled", True) is not True:
            errors.append("security.hub_sso_enabled must be true (Hub SSO cannot be disabled).")
        if sec.get("allow_insecure_http_lan", False) is not False:
            errors.append("security.allow_insecure_http_lan must be false (insecure HTTP on LAN is forbidden).")

    mods = cfg.get("modules") or {}
    seen_ports: dict[int, str] = {}
    if isinstance(hub_port, int) and 1024 <= hub_port <= 65535:
        seen_ports[hub_port] = "hub"

    for mid, mcfg in mods.items():
        if not isinstance(mcfg, dict) or not mcfg.get("enabled"):
            continue
        if mid == "hub":
            continue
        port = mcfg.get("port")
        if port is not None:
            if not isinstance(port, int) or not (1024 <= port <= 65535):
                errors.append(f"modules.{mid}.port must be an unprivileged TCP port (1024-65535).")
            elif port in seen_ports:
                errors.append(f"Port conflict: modules.{mid}.port ({port}) collides with '{seen_ports[port]}'.")
            else:
                seen_ports[port] = mid

    # Architectural rules for AdGuard Home:
    # 1. Non-root DNS must never use 5353 (conflicts with mDNS) or privileged ports (<1024).
    # 2. Admin UI must use an isolated HTTPS hostname (RFC 6265) and non-colliding ports.
    ag = mods.get("adguard") or {}
    if isinstance(ag, dict):
        raw_ag_host = ag.get("admin_https_hostname")
        if ag.get("enabled"):
            if not ag.get("use_root"):
                dns_port = ag.get("dns_port")
                if dns_port == 5353:
                    errors.append("modules.adguard.dns_port cannot use 5353 (conflicts with mDNS); choose another port >=1024 such as 5335.")
                elif not isinstance(dns_port, int) or not (1024 <= dns_port <= 65535):
                    errors.append("modules.adguard.dns_port without root must be between 1024 and 65535.")
            for key in ("admin_loopback_port", "admin_https_port"):
                p_val = ag.get(key)
                if not isinstance(p_val, int) or not (1024 <= p_val <= 65535):
                    errors.append(f"modules.adguard.{key} must be an unprivileged TCP port (1024-65535).")
                elif p_val in seen_ports:
                    errors.append(f"Port conflict: modules.adguard.{key} ({p_val}) collides with '{seen_ports[p_val]}'.")
                else:
                    seen_ports[p_val] = f"adguard.{key}"
            if not _is_valid_adguard_hostname(raw_ag_host):
                errors.append("modules.adguard.admin_https_hostname must be a valid distinct RFC hostname (e.g. adguard.omega.local) for cookie isolation.")
        elif raw_ag_host not in (None, "") and not _is_valid_adguard_hostname(raw_ag_host):
            errors.append("modules.adguard.admin_https_hostname must be a valid distinct RFC hostname (e.g. adguard.omega.local) for cookie isolation.")

    return errors


def atomic_write_text(path: Path, content: str, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to path with fsync and strict POSIX mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        if os.name == "posix":
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=mode)


def load_json_safe(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return copy.deepcopy(default)


def load_config(paths: OmegaPaths | None = None) -> dict[str, Any]:
    p = paths or resolve_paths()
    raw = load_json_safe(p.config_file, default={})
    if not isinstance(raw, dict):
        raw = {}
    return deep_merge(DEFAULT_CONFIG, raw)


def save_config(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> None:
    p = paths or resolve_paths()
    errs = validate_config(cfg)
    if errs:
        raise ValueError("; ".join(errs))
    p.ensure_dirs()
    cfg_to_save = copy.deepcopy(cfg)
    cfg_to_save["schema_version"] = SCHEMA_VERSION
    atomic_write_json(p.config_file, cfg_to_save, mode=0o600)


def parse_env_text(text: str) -> dict[str, str]:
    """Parse KEY=VALUE .env files using Python stdlib only."""
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].strip()
        result[key] = value
    return result


def load_env_file(
    path: Path | None = None,
    *,
    paths: OmegaPaths | None = None,
    allowed_keys: set[str] | None = None,
    override: bool = False,
) -> dict[str, str]:
    target = path or (paths or resolve_paths()).env_file
    if not target.is_file():
        return {}
    try:
        values = parse_env_text(target.read_text(encoding="utf-8"))
    except OSError:
        return {}
    loaded: dict[str, str] = {}
    for key, val in values.items():
        if allowed_keys is not None and key not in allowed_keys:
            continue
        loaded[key] = val
        if override or key not in os.environ:
            os.environ[key] = val
    return loaded


def write_env_file(values: dict[str, str], path: Path | None = None, *, paths: OmegaPaths | None = None) -> None:
    target = path or (paths or resolve_paths()).env_file
    lines = ["# Omega Server environment secrets (0600 — never commit to Git)"]
    for key in sorted(values):
        raw = str(values[key])
        if any(c in raw for c in (" ", "#", '"', "'", "$", "\n")):
            escaped = raw.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "")
            lines.append(f'{key}="{escaped}"')
        else:
            lines.append(f"{key}={raw}")
    atomic_write_text(target, "\n".join(lines) + "\n", mode=0o600)
