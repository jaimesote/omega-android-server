"""Optional Public IP watcher (M3): opt-in global IP change monitor over strict HTTPS."""

from __future__ import annotations

import ipaddress
import ssl
import time
import urllib.request
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.notifier import Notifier

DEFAULT_PROVIDERS = (
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
)


def parse_global_ip(raw: str) -> str | None:
    """Validate that raw text is strictly a global (non-private/non-reserved) IP address."""
    cand = str(raw or "").strip()
    if not cand or len(cand) > 64:
        return None
    try:
        addr = ipaddress.ip_address(cand)
    except ValueError:
        return None
    return str(addr) if addr.is_global else None


def fetch_public_ip(providers: tuple[str, ...] = DEFAULT_PROVIDERS, timeout: float = 5.0) -> str | None:
    ctx = ssl.create_default_context()
    for url in providers:
        if not str(url).startswith("https://"):
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "OmegaServer/1.0"})
            with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
                if resp.status == 200:
                    val = parse_global_ip(resp.read(128).decode("utf-8", errors="ignore"))
                    if val:
                        return val
        except Exception:
            continue
    return None


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    fetcher: Any = None,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    wcfg = (c.get("modules") or {}).get("watcher_public_ip") or {}
    if not wcfg.get("enabled") and fetcher is None:
        return {"enabled": False, "changed": False, "ip": None}

    providers = tuple(wcfg.get("providers") or DEFAULT_PROVIDERS)
    raw_ip = fetcher() if fetcher is not None else fetch_public_ip(providers)
    ip_str = parse_global_ip(raw_ip or "")
    if not ip_str:
        return {"enabled": True, "available": False, "changed": False, "ip": None}

    state_file = p.state_dir / "watcher_public_ip.json"
    state = load_json_safe(state_file, default={})
    prev = str(state.get("ip") or "") if isinstance(state, dict) else ""
    changed = bool(prev and prev != ip_str)
    if changed:
        Notifier(p).send(f"Omega Public IP changed: {prev} -> {ip_str}")

    atomic_write_json(state_file, {"ip": ip_str, "previous": prev, "updated_at": int(time.time())}, mode=0o600)
    return {"enabled": True, "available": True, "ip": ip_str, "previous": prev or None, "changed": changed}


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2))
