"""Background and scheduled watchers (M3): connectivity, CPU, energy, LAN network, public IP & daily report."""

from __future__ import annotations

from typing import Any

from omega_server.core.config import OmegaPaths, load_config, resolve_paths

WATCHER_NAMES = (
    "connectivity",
    "cpu",
    "energy",
    "network",
    "public_ip",
    "daily_report",
)


def run_watcher_once(
    name: str,
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Execute one pass of a named watcher cleanly."""
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    if name == "connectivity":
        from omega_server.modules.watchers.connectivity import run_once
        return run_once(cfg=c, paths=p)
    if name == "cpu":
        from omega_server.modules.watchers.cpu import run_once
        return run_once(cfg=c, paths=p)
    if name == "energy":
        from omega_server.modules.watchers.energy import run_once
        return run_once(cfg=c, paths=p)
    if name == "network":
        from omega_server.modules.watchers.network import run_once
        return run_once(cfg=c, paths=p)
    if name == "public_ip":
        from omega_server.modules.watchers.public_ip import run_once
        return run_once(cfg=c, paths=p)
    if name == "daily_report":
        from omega_server.modules.watchers.daily_report import run_once
        return run_once(cfg=c, paths=p, force=force)
    raise ValueError(f"Unknown watcher: {name!r}")
