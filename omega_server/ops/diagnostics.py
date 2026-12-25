"""System doctor & security/health self-check (`omega-ctl doctor`).

Explicitly differentiates:
  - `config_ok`: valid schema, secrets, 0600 permissions, TLS cert, Caddyfile.
  - `operational_ok`: all enabled runnable core/panel services active, zero disabled orphan PIDs.
  - `optional_unavailable`: optional external integrations (e.g. AdGuardHome binary absent,
    Telegram credentials unset) reported honestly as degraded/unavailable instead of operational.
  - `ok`: `config_ok and operational_ok` (unless `config_only=True` is explicitly requested).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from omega_server.core.auth import has_pin, read_hub_secrets, resolve_session_epoch
from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import OmegaPaths, load_config, resolve_paths, validate_config
from omega_server.modules.hub import resolve_hub_engine
from omega_server.modules.services import find_orphan_disabled_processes, list_services_status


def run_doctor(paths: OmegaPaths | None = None, *, config_only: bool = False) -> dict[str, Any]:
    p = paths or resolve_paths()
    cfg = load_config(p)
    caps = detect_capabilities(check_root=True)
    checks: list[dict[str, Any]] = []

    def _add(name: str, ok: bool, detail: str, severity: str = "info", category: str = "config") -> None:
        checks.append({"name": name, "ok": ok, "detail": detail, "severity": severity, "category": category})

    _add("config_exists", p.config_file.is_file(), str(p.config_file), "error", "config")
    cfg_errs = validate_config(cfg)
    _add("config_valid", len(cfg_errs) == 0, "; ".join(cfg_errs) or "schema v1 OK", "error", "config")
    _add("pin_configured", has_pin(p), "PBKDF2-SHA256 (200k)" if has_pin(p) else "Run: omega-ctl set-pin", "error", "config")
    _add("hub_keys_valid", read_hub_secrets(p) is not None, str(p.hub_key_file), "error", "config")
    epoch_val, epoch_src = resolve_session_epoch(p, create_if_missing=False)
    _add("session_epoch_ready", bool(epoch_val), f"mode={epoch_src}", "warn", "config")
    _add("caddyfile_exists", p.caddyfile.is_file(), str(p.caddyfile), "error", "config")

    net = cfg.get("network") or {}
    cert_p = Path(net.get("tls_cert") or (p.certs_dir / "omega-server.crt"))
    key_p = Path(net.get("tls_key") or (p.certs_dir / "omega-server.key"))
    _add("tls_cert_exists", cert_p.is_file() and key_p.is_file(), str(cert_p), "error", "config")

    engine = resolve_hub_engine(cfg)
    _add("hub_proxy_engine", True, f"engine={engine} (caddy_on_path={caps.binaries.get('caddy', False)})", "info", "config")

    for sec_path in (p.config_file, p.auth_file, p.hub_key_file, p.env_file, p.session_epoch_file, key_p):
        if sec_path.is_file() and os.name == "posix":
            mode = sec_path.stat().st_mode & 0o777
            _add(f"perm_{sec_path.name}", (mode & 0o077) == 0, f"mode={oct(mode)}", "error", "config")

    # Detect disabled modules that still have live orphan processes
    orphans = find_orphan_disabled_processes(cfg, p)
    _add(
        "no_disabled_orphan_processes",
        len(orphans) == 0,
        "none" if not orphans else f"orphan PIDs: {orphans}",
        "error",
        "runtime",
    )

    services = list_services_status(cfg, p)
    running_ids: list[str] = []
    stopped_ids: list[str] = []
    optional_unavailable: list[dict[str, str]] = []
    duplicate_pids: dict[str, list[int]] = {}

    for srv in services:
        sid = srv["id"]
        op_state = srv.get("operational_state", "stopped")
        pids = list(srv.get("pids") or [])
        if sid == "adguard" and isinstance(srv.get("adguard"), dict):
            # AdGuard in python_tls mode legitimately runs 1 proxy PID + 1 AdGuardHome binary PID
            bin_pids = list((srv["adguard"].get("backend") or {}).get("pids") or [])
            proxy_pids = [pid for pid in pids if pid not in set(bin_pids)]
            has_dups = len(bin_pids) > 1 or len(proxy_pids) > 1
        else:
            has_dups = len(pids) > 1
        if has_dups:
            duplicate_pids[sid] = pids

        if srv["active"]:
            running_ids.append(sid)
            _add(f"service_{sid}", True, f"state={op_state} port={srv['port']} pids={srv['pids']} rss={srv['rss_mb']}MB", "info", "runtime")
        elif sid == "adguard" and op_state == "degraded_no_binary":
            # Optional external binary absent: proxy is running, DNS explicitly NOT operational
            optional_unavailable.append({"id": sid, "state": op_state, "detail": "AdGuardHome binary not installed; isolated HTTPS proxy running but DNS is NOT active."})
            _add(f"service_{sid}", False, f"state={op_state} (proxy up, AdGuardHome binary absent, DNS inactive)", "warn", "optional")
        elif sid == "telegram_bot" and op_state == "unconfigured":
            optional_unavailable.append({"id": sid, "state": op_state, "detail": (srv.get("telegram") or {}).get("reason", "Not configured")})
            _add(f"service_{sid}", False, f"state=unconfigured ({(srv.get('telegram') or {}).get('reason', '')})", "warn", "optional")
        else:
            stopped_ids.append(sid)
            sev = "warn" if config_only else "error"
            _add(f"service_{sid}", False, f"state={op_state} port={srv['port']} pids={srv['pids']}", sev, "runtime")

    _add(
        "duplicate_pids",
        len(duplicate_pids) == 0,
        "none" if not duplicate_pids else f"duplicate PIDs: {duplicate_pids}",
        "error",
        "runtime",
    )

    config_ok = all(c["ok"] for c in checks if c["category"] == "config" and c["severity"] == "error")
    operational_ok = (len(stopped_ids) == 0) and (len(orphans) == 0) and (len(duplicate_pids) == 0)
    overall_ok = config_ok if config_only else (config_ok and operational_ok)

    return {
        "ok": overall_ok,
        "config_ok": config_ok,
        "operational_ok": operational_ok,
        "config_only": bool(config_only),
        "proxy_engine": engine,
        "services_summary": {
            "running": running_ids,
            "stopped_or_failed": stopped_ids,
            "optional_unavailable": optional_unavailable,
            "orphans": orphans,
            "duplicate_pids": duplicate_pids,
        },
        "capabilities": caps.to_dict(),
        "advisories": caps.advisories(),
        "checks": checks,
    }
