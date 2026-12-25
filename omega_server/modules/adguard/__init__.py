"""AdGuard Home integration (M4 + M8 hardening): non-root DNS safety, config preservation, binary lifecycle & isolated HTTPS origin.

Architectural invariants enforced:
  1. Never defaults to or permits port 5353 (mDNS conflict) without root; defaults to 5335 (configurable).
  2. Never exposes AdGuard admin UI over plain HTTP on LAN: AdGuard binds strictly to 127.0.0.1
     and is published ONLY over an independent HTTPS origin on a distinct hostname (default
     `adguard.omega.local`) for real RFC 6265 cookie isolation (Caddy and python_tls parity).
  3. Never overwrites custom AdGuardHome.yaml settings (users, filters, user_rules, upstreams)
     on render, boot, restart, or update — separates init, targeted sync/migration, backup & recovery.
  4. Never declares DNS operational solely because the HTTPS proxy is running: independently probes
     the AdGuardHome binary process, loopback admin HTTP backend, and live UDP RFC 1035 DNS queries.
"""

from __future__ import annotations

import html
import http.client
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.auth import HUB_COOKIE_NAME, HUB_HEADER
from omega_server.core.config import OmegaPaths, atomic_write_text, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.network import is_port_in_use
from omega_server.core.process import find_binary_pids, find_module_pids, terminate_pids
from omega_server.core.server import OmegaHTTPServer, OmegaRequestHandler
from omega_server.core.tls import ensure_tls_certificate

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
ADGUARD_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self'"
)
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host",
})
_OVERRIDDEN_RESP_HDRS = frozenset({
    "content-length",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
})


def adguard_config(cfg: dict[str, Any]) -> dict[str, Any]:
    raw = (cfg.get("modules") or {}).get("adguard") or {}
    return {
        "enabled": bool(raw.get("enabled", False)),
        "admin_loopback_port": int(raw.get("admin_loopback_port", 3000)),
        "admin_https_port": int(raw.get("admin_https_port", 8444)),
        "admin_https_hostname": str(raw.get("admin_https_hostname") or "adguard.omega.local").strip().lower(),
        "dns_port": int(raw.get("dns_port", 5335)),
        "use_root": bool(raw.get("use_root", False)),
    }


def validate_adguard_config(ag: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    use_root = bool(ag.get("use_root", False))
    dns_port = ag.get("dns_port")
    if not isinstance(dns_port, int):
        errs.append("adguard.dns_port must be an integer.")
    elif not use_root:
        if dns_port == 5353:
            errs.append("adguard.dns_port cannot be 5353 (conflicts with mDNS); choose another unprivileged port such as 5335.")
        elif not (1024 <= dns_port <= 65535):
            errs.append("adguard.dns_port without root must be in range 1024-65535.")
    else:
        if not (1 <= dns_port <= 65535):
            errs.append("adguard.dns_port must be in range 1-65535.")

    lb_port = ag.get("admin_loopback_port")
    https_port = ag.get("admin_https_port")
    for label, p in (("admin_loopback_port", lb_port), ("admin_https_port", https_port)):
        if not isinstance(p, int) or not (1024 <= p <= 65535):
            errs.append(f"adguard.{label} must be an unprivileged TCP port (1024-65535).")
    if lb_port == https_port:
        errs.append("adguard.admin_loopback_port and admin_https_port must differ.")

    host = str(ag.get("admin_https_hostname") or "").strip().lower()
    if not HOSTNAME_RE.fullmatch(host) or host in ("localhost", "127.0.0.1"):
        errs.append("adguard.admin_https_hostname must be a valid distinct hostname (e.g. adguard.omega.local) for RFC 6265 cookie isolation.")
    return errs


def find_adguard_binary(paths: OmegaPaths) -> Path | None:
    """Locate AdGuardHome executable (supports OMEGA_ADGUARD_BIN override for isolated testing)."""
    override = (os.environ.get("OMEGA_ADGUARD_BIN") or "").strip()
    if override:
        p_ov = Path(override).expanduser()
        if p_ov.is_file() and os.access(p_ov, os.X_OK):
            return p_ov
    local_bin = paths.data_dir / "bin" / "AdGuardHome"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return local_bin
    found = shutil.which("AdGuardHome") or shutil.which("adguardhome")
    return Path(found) if found else None


def adguard_yaml_path(paths: OmegaPaths) -> Path:
    return paths.config_dir / "AdGuardHome.yaml"


def adguard_yaml_backup_path(paths: OmegaPaths) -> Path:
    return paths.config_dir / "AdGuardHome.yaml.bak"


def adguard_work_dir(paths: OmegaPaths) -> Path:
    return paths.data_dir / "adguard"


def _dns_bind_host(cfg: dict[str, Any], ag: dict[str, Any]) -> str:
    if ag["use_root"]:
        return "0.0.0.0"
    return str((cfg.get("network") or {}).get("lan_ip") or "127.0.0.1").strip() or "127.0.0.1"


def render_adguard_yaml(cfg: dict[str, Any], paths: OmegaPaths) -> str:
    """Render initial default AdGuardHome.yaml bound strictly to 127.0.0.1 for HTTP admin."""
    ag = adguard_config(cfg)
    errs = validate_adguard_config(ag)
    if errs:
        raise ValueError("; ".join(errs))

    dns_bind = _dns_bind_host(cfg, ag)
    return (
        "# Generated by Omega Server (AdGuard Home integration)\n"
        "# Admin UI is intentionally bound ONLY to loopback 127.0.0.1 — never plain HTTP on LAN.\n"
        f"# Access securely via isolated HTTPS origin: https://{ag['admin_https_hostname']}:{ag['admin_https_port']}/\n"
        "http:\n"
        f"  address: 127.0.0.1:{ag['admin_loopback_port']}\n"
        "dns:\n"
        "  bind_hosts:\n"
        f"    - {dns_bind}\n"
        f"  port: {ag['dns_port']}\n"
        "  upstream_dns:\n"
        "    - https://dns.quad9.net/dns-query\n"
        "    - https://cloudflare-dns.com/dns-query\n"
        "  bootstrap_dns:\n"
        "    - 9.9.9.9\n"
        "    - 1.1.1.1\n"
        "  enable_dnssec: true\n"
        "tls:\n"
        "  enabled: false\n"
        "schema_version: 28\n"
    )


def _is_valid_yaml_like(text: str) -> bool:
    """Sanity-check that an existing AdGuardHome.yaml is readable UTF-8 YAML with top-level keys."""
    if not text or "\x00" in text:
        return False
    has_key = False
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^[A-Za-z0-9_.-]+\s*:", raw):
            has_key = True
            break
    return has_key


def _detect_section_child_indent(lines: list[str], sec_start: int, sec_end: int) -> str:
    """Detect exact direct-child indentation of a top-level YAML mapping section."""
    for j in range(sec_start + 1, sec_end):
        ln = lines[j]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"^(\s+)\S", ln)
        if m:
            return m.group(1)
    return "  "


def _update_yaml_section_scalar(lines: list[str], section: str, key: str, value: str) -> list[str]:
    """Update or insert direct-child `<key>: <value>` inside top-level `<section>:` without touching nested subsections."""
    sec_re = re.compile(rf"^{re.escape(section)}\s*:\s*(?:#.*)?$")
    top_re = re.compile(r"^[A-Za-z0-9_.-]+\s*:")

    out = list(lines)
    sec_start = -1
    for i, ln in enumerate(out):
        if sec_re.match(ln):
            sec_start = i
            break
    if sec_start < 0:
        if out and out[-1].strip():
            out.append("")
        out.append(f"{section}:")
        out.append(f"  {key}: {value}")
        return out

    sec_end = len(out)
    for j in range(sec_start + 1, len(out)):
        if top_re.match(out[j]):
            sec_end = j
            break

    child_indent = _detect_section_child_indent(out, sec_start, sec_end)
    key_re = re.compile(rf"^{re.escape(child_indent)}{re.escape(key)}\s*:")
    for j in range(sec_start + 1, sec_end):
        if key_re.match(out[j]):
            out[j] = f"{child_indent}{key}: {value}"
            return out

    out.insert(sec_start + 1, f"{child_indent}{key}: {value}")
    return out


def _update_yaml_section_list(lines: list[str], section: str, key: str, items: list[str]) -> list[str]:
    """Update or insert direct-child list `<key>:` inside `<section>:` while preserving sibling & nested keys."""
    sec_re = re.compile(rf"^{re.escape(section)}\s*:\s*(?:#.*)?$")
    top_re = re.compile(r"^[A-Za-z0-9_.-]+\s*:")

    out = list(lines)
    sec_start = -1
    for i, ln in enumerate(out):
        if sec_re.match(ln):
            sec_start = i
            break
    if sec_start < 0:
        if out and out[-1].strip():
            out.append("")
        out.append(f"{section}:")
        out.append(f"  {key}:")
        for it in items:
            out.append(f"    - {it}")
        return out

    sec_end = len(out)
    for j in range(sec_start + 1, len(out)):
        if top_re.match(out[j]):
            sec_end = j
            break

    child_indent = _detect_section_child_indent(out, sec_start, sec_end)
    key_re = re.compile(rf"^{re.escape(child_indent)}{re.escape(key)}\s*:")
    for j in range(sec_start + 1, sec_end):
        if key_re.match(out[j]):
            k = j + 1
            while k < sec_end:
                ln = out[k]
                if not ln.strip():
                    break
                if ln.startswith(child_indent + "  -") or ln.startswith(child_indent + "-"):
                    k += 1
                else:
                    break
            replacement = [f"{child_indent}{key}:"] + [f"{child_indent}  - {it}" for it in items]
            out[j:k] = replacement
            return out

    insert_block = [f"{child_indent}{key}:"] + [f"{child_indent}  - {it}" for it in items]
    out[sec_start + 1 : sec_start + 1] = insert_block
    return out


def init_adguard_config(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> tuple[Path, str]:
    """Initialize AdGuardHome.yaml ONLY if missing. Never overwrites existing custom files."""
    p = paths or resolve_paths()
    p.ensure_dirs()
    out = adguard_yaml_path(p)
    if out.is_file():
        return out, "existing"
    atomic_write_text(out, render_adguard_yaml(cfg, p), mode=0o600)
    return out, "initialized"


def sync_adguard_config(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> tuple[Path, str]:
    """Safely synchronize Omega-managed transport keys in AdGuardHome.yaml while preserving user customizations.

    Distinguishes:
      - 'initialized': created fresh default YAML when missing.
      - 'preserved_unchanged': existing YAML already matches managed keys (no rewrite needed).
      - 'migrated_preserved': backed up existing YAML to AdGuardHome.yaml.bak and updated ONLY
        http.address (loopback), dns.bind_hosts, and dns.port while keeping users, filters,
        upstreams, user_rules, and all other custom sections intact.
      - 'recovered_from_corrupt': existing file was unreadable/corrupt; quarantined to
        AdGuardHome.yaml.corrupt.<ts> and recovered from backup or fresh template.
    """
    p = paths or resolve_paths()
    p.ensure_dirs()
    ag = adguard_config(cfg)
    errs = validate_adguard_config(ag)
    if errs:
        raise ValueError("; ".join(errs))

    out = adguard_yaml_path(p)
    bak = adguard_yaml_backup_path(p)

    if not out.is_file():
        atomic_write_text(out, render_adguard_yaml(cfg, p), mode=0o600)
        return out, "initialized"

    try:
        existing_text = out.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        existing_text = ""

    if not _is_valid_yaml_like(existing_text):
        corrupt_copy = p.config_dir / f"AdGuardHome.yaml.corrupt.{int(time.time())}"
        try:
            shutil.copy2(out, corrupt_copy)
        except OSError:
            pass
        if bak.is_file():
            try:
                bak_text = bak.read_text(encoding="utf-8")
                if _is_valid_yaml_like(bak_text):
                    existing_text = bak_text
                else:
                    existing_text = render_adguard_yaml(cfg, p)
            except OSError:
                existing_text = render_adguard_yaml(cfg, p)
        else:
            existing_text = render_adguard_yaml(cfg, p)
        updated = _apply_managed_yaml_keys(existing_text, cfg, ag)
        atomic_write_text(out, updated, mode=0o600)
        return out, "recovered_from_corrupt"

    updated = _apply_managed_yaml_keys(existing_text, cfg, ag)
    if updated == existing_text:
        return out, "preserved_unchanged"

    # Backup before migrating managed keys so user can always recover
    atomic_write_text(bak, existing_text, mode=0o600)
    atomic_write_text(out, updated, mode=0o600)
    return out, "migrated_preserved"


def _apply_managed_yaml_keys(yaml_text: str, cfg: dict[str, Any], ag: dict[str, Any]) -> str:
    lines = yaml_text.splitlines()
    # Migrate legacy top-level bind_host/bind_port if present alongside http.address
    dns_bind = _dns_bind_host(cfg, ag)
    lines = _update_yaml_section_scalar(lines, "http", "address", f"127.0.0.1:{ag['admin_loopback_port']}")
    lines = _update_yaml_section_list(lines, "dns", "bind_hosts", [dns_bind])
    lines = _update_yaml_section_scalar(lines, "dns", "port", str(ag["dns_port"]))
    return "\n".join(lines).rstrip("\n") + "\n"


def restore_adguard_backup(paths: OmegaPaths | None = None) -> tuple[bool, str]:
    """Restore AdGuardHome.yaml from AdGuardHome.yaml.bak if valid."""
    p = paths or resolve_paths()
    bak = adguard_yaml_backup_path(p)
    if not bak.is_file():
        return False, "No AdGuardHome.yaml.bak backup found."
    try:
        text = bak.read_text(encoding="utf-8")
    except OSError as exc:
        return False, str(exc)
    if not _is_valid_yaml_like(text):
        return False, "Backup AdGuardHome.yaml.bak is not valid YAML."
    atomic_write_text(adguard_yaml_path(p), text, mode=0o600)
    return True, f"Restored {adguard_yaml_path(p)} from backup."


def write_adguard_config(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> Path:
    """Backward-compatible wrapper that safely preserves custom YAML via sync_adguard_config()."""
    out, _mode = sync_adguard_config(cfg, paths)
    return out


def ensure_adguard_tls_cert(cfg: dict[str, Any], paths: OmegaPaths) -> tuple[bool, Path, Path, str]:
    """Ensure a dedicated SAN TLS certificate for AdGuard's distinct HTTPS hostname ONLY (no IP SANs)."""
    ag = adguard_config(cfg)
    lan_ip = str((cfg.get("network") or {}).get("lan_ip") or "127.0.0.1").strip()
    return ensure_tls_certificate(
        lan_ip,
        paths=paths,
        cert_name="adguard.crt",
        key_name="adguard.key",
        extra_dns_names=[ag["admin_https_hostname"]],
        include_ip_san=False,
    )


def _render_caddy_unavailable_html(cfg: dict[str, Any]) -> str:
    """Single-line HTML for Caddy handle_errors (zero double-quotes or braces for safe Caddyfile embedding)."""
    lang = normalize_lang(cfg.get("language"))
    if lang == "es":
        title = "AdGuard Home no disponible"
        body = (
            "AdGuard Home no está respondiendo en este momento (binario no instalado o servicio detenido). "
            "Este proxy HTTPS aislado por sí solo no activa el servicio DNS. "
            "Comprueba el panel de Servicios en el Hub o ejecuta omega-ctl adguard-status."
        )
    else:
        title = "AdGuard Home Unavailable"
        body = (
            "AdGuard Home is not currently responding (binary not installed or service stopped). "
            "This isolated HTTPS proxy alone does not provide DNS. "
            "Check the Services panel in the Hub or run omega-ctl adguard-status."
        )
    return (
        f"<!DOCTYPE html><html lang='{lang}' style='color-scheme:dark'>"
        f"<head><meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title></head>"
        "<body style='font-family:system-ui,sans-serif;background:#090d16;color:#f1f5f9;padding:32px;max-width:680px;margin:0 auto'>"
        "<main style='background:#121826;border:1px solid #1e2638;border-radius:14px;padding:24px'>"
        f"<h1>🛡️ {html.escape(title)}</h1>"
        f"<p style='color:#cbd5e1;line-height:1.5'>{html.escape(body)}</p>"
        "</main></body></html>"
    )


def render_adguard_caddy_block(cfg: dict[str, Any], paths: OmegaPaths) -> str:
    """Render an independent Caddy v2 HTTPS site block with full RFC 6265 & python_tls parity.

    - Binds strictly to configured lan_ip.
    - Dedicated TLS cert (DNS:<admin_https_hostname> only).
    - Rejects wrong Host headers with 421 Misdirected Request.
    - Strips X-Omega-Hub and strips ALL __Host-omega_sess cookies (preserving AdGuard cookies).
    - Returns a friendly bilingual 503 status page via handle_errors when AdGuardHome is absent/stopped.
    """
    ag = adguard_config(cfg)
    if not ag["enabled"]:
        return ""
    errs = validate_adguard_config(ag)
    if errs:
        raise ValueError("; ".join(errs))

    net = cfg.get("network") or {}
    lan_ip = str(net.get("lan_ip") or "127.0.0.1").strip() or "127.0.0.1"
    tls_mode = (net.get("tls_mode") or "custom_cert").strip()
    cert_p = paths.certs_dir / "adguard.crt"
    key_p = paths.certs_dir / "adguard.key"
    ag_host = ag["admin_https_hostname"]
    unavail_html = _render_caddy_unavailable_html(cfg)

    lines = [
        "",
        f"# ---- AdGuard Home Isolated Admin HTTPS Origin ({ag_host}) ----",
        "# Distinct hostname isolates AdGuard session cookies from Hub cookies (RFC 6265).",
        f"https://:{ag['admin_https_port']} {{",
        f"\tbind {lan_ip}",
    ]
    if tls_mode == "caddy_local":
        lines.append("\ttls internal")
    else:
        lines.append(f'\ttls "{cert_p}" "{key_p}"')
    lines.extend([
        "\theader {",
        "\t\tX-Content-Type-Options nosniff",
        "\t\tX-Frame-Options SAMEORIGIN",
        "\t\tReferrer-Policy no-referrer",
        "\t\tStrict-Transport-Security \"max-age=31536000\"",
        f'\t\tContent-Security-Policy "{ADGUARD_CSP}"',
        "\t}",
        f"\t@adguard_host host {ag_host}",
        "\thandle @adguard_host {",
        "\t\troute {",
        f"\t\t\trequest_header -{HUB_HEADER}",
        # Use non-empty "$1" with empty capture group () so Caddy v2.6.2+ always parses
        # these directives as regexp `replace` (Caddy 2.6.2 treats an empty "" 3rd arg as `set`).
        f'\t\t\trequest_header Cookie "()(?:^|;)\\s*{HUB_COOKIE_NAME}\\s*=[^;]*" "$1"',
        f'\t\t\trequest_header Cookie "(?:^|;)\\s*{HUB_COOKIE_NAME}(?:\\s*;\\s*{HUB_COOKIE_NAME})*\\s*(;)" "$1"',
        f'\t\t\trequest_header Cookie "()(?:^|;)\\s*{HUB_COOKIE_NAME}\\s*$" "$1"',
        '\t\t\trequest_header Cookie "()^\\s*;\\s*" "$1"',
        '\t\t\trequest_header Cookie "()\\s*;\\s*$" "$1"',
        '\t\t\t@no_remaining_cookie not header_regexp Cookie \\S',
        '\t\t\trequest_header @no_remaining_cookie -Cookie',
        f"\t\t\treverse_proxy 127.0.0.1:{ag['admin_loopback_port']}",
        "\t\t}",
        "\t}",
        "\thandle {",
        f'\t\trespond "Misdirected Request: AdGuard admin requires dedicated hostname {ag_host}." 421',
        "\t}",
        "\thandle_errors {",
        "\t\t@upstream_down expression `{http.error.status_code} in [502, 503, 504]`",
        "\t\thandle @upstream_down {",
        '\t\t\theader Content-Type "text/html; charset=utf-8"',
        "\t\t\theader X-Content-Type-Options nosniff",
        f'\t\t\trespond "{unavail_html}" 503',
        "\t\t}",
        "\t}",
        "}",
        "",
    ])
    return "\n".join(lines)


# --- Real AdGuardHome binary process management & independent DNS/backend diagnostics ---

def find_adguard_binary_pids(paths: OmegaPaths) -> list[int]:
    """Find live AdGuardHome binary processes belonging specifically to THIS Omega instance."""
    yaml_str = str(adguard_yaml_path(paths))
    pids: list[int] = []
    # Match either real AdGuardHome binary or Python test double invoked with our yaml path
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    my_pid = os.getpid()
    proc_root = Path("/proc")
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            if my_uid is not None and entry.stat().st_uid != my_uid:
                continue
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rp = stat_txt.rfind(")")
            if rp < 0:
                continue
            if stat_txt[rp + 2 :].split()[0] == "Z":
                continue
            raw_cmd = (entry / "cmdline").read_bytes()
        except (OSError, IndexError):
            continue
        if not raw_cmd:
            continue
        argv = [a.decode("utf-8", "surrogateescape") for a in raw_cmd.split(b"\x00") if a]
        if yaml_str in argv:
            pids.append(pid)
    return sorted(set(pids))


def find_adguard_proxy_pids(paths: OmegaPaths) -> list[int]:
    """Find isolated HTTPS proxy PIDs (python_tls or Caddy serving our Caddyfile)."""
    py_pids = [pid for pid, _ in find_module_pids("omega_server.modules.adguard", config_dir=paths.config_dir)]
    if py_pids:
        return py_pids
    return [pid for pid, _ in find_binary_pids("caddy", match_arg=str(paths.caddyfile))]


def start_adguard_binary(cfg: dict[str, Any], paths: OmegaPaths) -> tuple[bool, str]:
    """Start the real AdGuardHome binary bound to our preserved AdGuardHome.yaml."""
    binary = find_adguard_binary(paths)
    if binary is None:
        return False, "AdGuardHome binary not installed (install AdGuardHome or place binary in data/bin/AdGuardHome)."

    ag = adguard_config(cfg)
    errs = validate_adguard_config(ag)
    if errs:
        return False, "; ".join(errs)

    existing = find_adguard_binary_pids(paths)
    if existing:
        return True, f"AdGuardHome binary already running (PIDs {existing})."

    yaml_p, _mode = sync_adguard_config(cfg, paths)
    work_d = adguard_work_dir(paths)
    work_d.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(work_d, 0o700)
        except OSError:
            pass

    paths.ensure_dirs()
    log_p = paths.logs_dir / "adguard-binary.log"
    env = os.environ.copy()
    env["OMEGA_CONFIG_DIR"] = str(paths.config_dir)
    env["OMEGA_DATA_DIR"] = str(paths.data_dir)
    env["OMEGA_STATE_DIR"] = str(paths.state_dir)

    with open(log_p, "a", encoding="utf-8") as logf:
        proc = subprocess.Popen(
            [str(binary), "-c", str(yaml_p), "-w", str(work_d), "--no-check-update"],
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=logf,
            env=env,
            start_new_session=True,
            close_fds=True,
        )

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False, f"AdGuardHome exited immediately with code {proc.returncode} (see {log_p})."
        if is_port_in_use(ag["admin_loopback_port"], "127.0.0.1"):
            return True, f"Started AdGuardHome binary (PID {proc.pid}, admin 127.0.0.1:{ag['admin_loopback_port']}, DNS :{ag['dns_port']})."
        time.sleep(0.15)
    return False, f"AdGuardHome started (PID {proc.pid}) but loopback admin 127.0.0.1:{ag['admin_loopback_port']} did not respond in time."


def stop_adguard_binary(paths: OmegaPaths) -> tuple[bool, str]:
    """Stop our instance's AdGuardHome binary cleanly."""
    pids = find_adguard_binary_pids(paths)
    if not pids:
        return True, "AdGuardHome binary already stopped."
    if terminate_pids(pids):
        return True, f"Stopped AdGuardHome binary (PIDs {pids})."
    return False, f"Failed to terminate AdGuardHome binary PIDs {pids}."


def probe_dns_udp(host: str, port: int, *, qname: str = "localhost", timeout: float = 0.8) -> dict[str, Any]:
    """Send a genuine RFC 1035 UDP DNS A-record query and verify a valid DNS response header."""
    txid = secrets.randbits(16)
    # Header: ID, Flags=0x0100 (standard query, RD=1), QDCOUNT=1, AN/NS/AR=0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".") if p)
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    packet = header + question

    probe_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    t0 = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (probe_host, int(port)))
            resp, _addr = sock.recvfrom(512)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if len(resp) >= 12:
            r_txid, r_flags = struct.unpack("!HH", resp[:4])
            is_response = bool(r_flags & 0x8000)
            rcode = r_flags & 0x000F
            if r_txid == txid and is_response:
                return {"operational": True, "rtt_ms": rtt_ms, "rcode": rcode, "target": f"{probe_host}:{port}"}
        return {"operational": False, "rtt_ms": rtt_ms, "error": "malformed_dns_response", "target": f"{probe_host}:{port}"}
    except OSError as exc:
        return {"operational": False, "rtt_ms": None, "error": type(exc).__name__, "target": f"{probe_host}:{port}"}


def adguard_status(cfg: dict[str, Any], paths: OmegaPaths | None = None, *, probe_dns: bool = True) -> dict[str, Any]:
    """Report independent, honest status for proxy, AdGuardHome binary backend, and live DNS."""
    p = paths or resolve_paths()
    ag = adguard_config(cfg)
    binary = find_adguard_binary(p)
    bin_pids = find_adguard_binary_pids(p)
    lan_ip = str((cfg.get("network") or {}).get("lan_ip") or "127.0.0.1").strip() or "127.0.0.1"
    proxy_up = is_port_in_use(ag["admin_https_port"], lan_ip)
    backend_up = is_port_in_use(ag["admin_loopback_port"], "127.0.0.1")
    dns_bind = _dns_bind_host(cfg, ag)

    dns_probe = probe_dns_udp(dns_bind, ag["dns_port"]) if (probe_dns and (bin_pids or backend_up)) else {
        "operational": False,
        "rtt_ms": None,
        "error": "backend_not_running",
        "target": f"{'127.0.0.1' if dns_bind == '0.0.0.0' else dns_bind}:{ag['dns_port']}",
    }

    if proxy_up and backend_up and dns_probe["operational"]:
        overall = "operational"
    elif binary is None and proxy_up:
        overall = "degraded_no_binary"
    elif proxy_up and not backend_up:
        overall = "degraded_proxy_only"
    elif proxy_up and backend_up and not dns_probe["operational"]:
        overall = "degraded_dns_unreachable"
    elif backend_up and dns_probe["operational"] and not proxy_up:
        overall = "degraded_proxy_stopped"
    else:
        overall = "stopped"

    note = (
        "Without root, standard DNS clients expect port 53 while AdGuard listens on "
        f"port {ag['dns_port']} (never 5353/mDNS). Use a router port-forward, local VPN DNS wrapper, "
        "or explicit custom port."
    ) if not ag["use_root"] else "Running in root mode (port 53 permitted)."

    return {
        "enabled": ag["enabled"],
        "overall_state": overall,
        "installed": binary is not None,
        "binary_path": str(binary) if binary else None,
        "binary_pids": bin_pids,
        "proxy": {
            "running": proxy_up,
            "https_url": f"https://{ag['admin_https_hostname']}:{ag['admin_https_port']}/",
            "port": ag["admin_https_port"],
            "hostname": ag["admin_https_hostname"],
        },
        "backend": {
            "running": backend_up,
            "pids": bin_pids,
            "admin_loopback_addr": f"127.0.0.1:{ag['admin_loopback_port']}",
        },
        "dns": {
            "port": ag["dns_port"],
            "bind_host": dns_bind,
            "use_root": ag["use_root"],
            "operational": bool(dns_probe["operational"]),
            "rtt_ms": dns_probe.get("rtt_ms"),
            "probe_error": dns_probe.get("error"),
            "non_root_dns_note": note,
        },
        # Backward-compatible flat fields
        "admin_loopback_running": backend_up,
        "admin_loopback_addr": f"127.0.0.1:{ag['admin_loopback_port']}",
        "admin_https_url": f"https://{ag['admin_https_hostname']}:{ag['admin_https_port']}/",
        "dns_port": ag["dns_port"],
        "dns_operational": bool(dns_probe["operational"]),
        "use_root": ag["use_root"],
        "non_root_dns_note": note,
        "yaml_exists": adguard_yaml_path(p).is_file(),
        "yaml_backup_exists": adguard_yaml_backup_path(p).is_file(),
    }


def _strip_hub_cookies(cookie_header: str) -> str:
    """Ensure Omega Hub SSO cookie is NEVER forwarded to AdGuard Home while preserving AdGuard cookies."""
    kept: list[str] = []
    for part in cookie_header.split(";"):
        name = part.strip().split("=", 1)[0].strip()
        if name and name != HUB_COOKIE_NAME:
            kept.append(part.strip())
    return "; ".join(kept)


def _render_uninstalled_status_html(cfg: dict[str, Any], _st: dict[str, Any] | None = None) -> str:
    lang = normalize_lang(cfg.get("language"))
    title = "AdGuard Home no disponible" if lang == "es" else "AdGuard Home Unavailable"
    msg = (
        "AdGuard Home no está respondiendo en este momento (binario no instalado o servicio detenido). "
        "Este proxy HTTPS aislado por sí solo no activa el servicio DNS. "
        "Comprueba el panel de Servicios en el Hub o ejecuta <code>omega-ctl adguard-status</code>."
        if lang == "es"
        else "AdGuard Home is not currently responding (binary not installed or service stopped). "
        "This isolated HTTPS proxy alone does not provide DNS. "
        "Check the Services panel in the Hub or run <code>omega-ctl adguard-status</code>."
    )
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>:root{{color-scheme:dark}}body{{font-family:system-ui,sans-serif;background:#090d16;color:#f1f5f9;padding:32px;max-width:680px;margin:0 auto}}
.card{{background:#121826;border:1px solid #1e2638;border-radius:14px;padding:24px}}
code{{background:#0d1420;padding:2px 6px;border-radius:6px;color:#60a5fa}}</style></head>
<body><main class="card"><h1>🛡️ {html.escape(title)}</h1><p style="color:#cbd5e1;line-height:1.5">{msg}</p></main></body></html>"""


class AdGuardIsolatedHTTPSHandler(OmegaRequestHandler):
    """Independent HTTPS reverse proxy enforcing hostname isolation and zero Hub cookie/header leakage."""

    max_body_bytes = 1024 * 1024

    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def _check_host_isolation(self, expected_hostname: str) -> bool:
        raw_host = (self.headers.get("Host") or "").strip().lower()
        req_host = raw_host.split(":", 1)[0]
        if req_host != expected_hostname:
            self.send_json(
                421,
                {
                    "error": "Misdirected Request: AdGuard admin requires its dedicated hostname for RFC 6265 cookie isolation.",
                    "expected_hostname": expected_hostname,
                },
            )
            return False
        return True

    def _send_unavailable_503(self, cfg: dict[str, Any], *, head_only: bool) -> None:
        body = _render_uninstalled_status_html(cfg).encode("utf-8")
        self.send_response(503)
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", ADGUARD_CSP)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _proxy(self, method: str) -> None:
        paths = self._paths()
        cfg = self._cfg()
        ag = adguard_config(cfg)
        if not self._check_host_isolation(ag["admin_https_hostname"]):
            return

        if not is_port_in_use(ag["admin_loopback_port"], "127.0.0.1"):
            self._send_unavailable_503(cfg, head_only=(method == "HEAD"))
            return

        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if te:
            if "chunked" in te:
                self.send_json(411, {"error": "Length Required: Transfer-Encoding chunked is not supported."})
            else:
                self.send_json(501, {"error": "Transfer-Encoding is not supported."})
            return

        body = b""
        raw_len_hdr = self.headers.get("Content-Length")
        if raw_len_hdr is not None:
            raw_len = raw_len_hdr.strip()
            if not raw_len.isdigit():
                self.send_json(400, {"error": "Invalid Content-Length."})
                return
            length = int(raw_len)
            if length > self.max_body_bytes:
                self.send_json(413, {"error": "Payload Too Large."})
                return
            if length > 0:
                body = self.rfile.read(length)

        fwd_headers: dict[str, str] = {}
        cookie_parts: list[str] = []
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in HOP_BY_HOP or kl == HUB_HEADER.lower() or kl == "content-length":
                continue
            if kl == "cookie":
                cleaned = _strip_hub_cookies(v)
                if cleaned:
                    cookie_parts.append(cleaned)
                continue
            fwd_headers[k] = v
        if cookie_parts:
            fwd_headers["Cookie"] = "; ".join(cookie_parts)
        fwd_headers["X-Forwarded-Proto"] = "https"

        conn = http.client.HTTPConnection("127.0.0.1", ag["admin_loopback_port"], timeout=10)
        try:
            req_body = body if (body or method in ("POST", "PUT", "PATCH")) else None
            conn.request(method, self.path, body=req_body, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            self.send_response(resp.status)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            has_csp = False
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in HOP_BY_HOP or kl in _OVERRIDDEN_RESP_HDRS:
                    continue
                if kl == "content-security-policy":
                    has_csp = True
                self.send_header(k, v)
            if not has_csp:
                self.send_header("Content-Security-Policy", ADGUARD_CSP)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(resp_body)
        except OSError:
            self._send_unavailable_503(cfg, head_only=(method == "HEAD"))
        finally:
            conn.close()

    def do_GET(self) -> None:
        self._proxy("GET")

    def do_HEAD(self) -> None:
        self._proxy("HEAD")

    def do_POST(self) -> None:
        self._proxy("POST")

    def do_PUT(self) -> None:
        self._proxy("PUT")

    def do_PATCH(self) -> None:
        self._proxy("PATCH")

    def do_DELETE(self) -> None:
        self._proxy("DELETE")

    def do_OPTIONS(self) -> None:
        self._proxy("OPTIONS")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    paths = resolve_paths()
    cfg = load_config(paths)
    ag = adguard_config(cfg)
    errs = validate_adguard_config(ag)
    if errs:
        print(f"[omega:adguard] invalid config: {'; '.join(errs)}", file=sys.stderr)
        return 2

    sync_adguard_config(cfg, paths)
    ok_tls, cert_p, key_p, msg_tls = ensure_adguard_tls_cert(cfg, paths)
    if not ok_tls:
        print(f"[omega:adguard] TLS cert error: {msg_tls}", file=sys.stderr)
        return 1

    bind_host = str((cfg.get("network") or {}).get("lan_ip") or "127.0.0.1").strip()
    port = int(args[0]) if args and args[0].isdigit() else ag["admin_https_port"]

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))

    server = OmegaHTTPServer((bind_host, port), AdGuardIsolatedHTTPSHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.omega_paths = paths  # type: ignore[attr-defined]
    server.omega_config = cfg  # type: ignore[attr-defined]

    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    signal.signal(signal.SIGINT, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    print(
        f"[omega:adguard] isolated HTTPS admin on https://{ag['admin_https_hostname']}:{port}/ "
        f"(bound {bind_host}:{port} -> 127.0.0.1:{ag['admin_loopback_port']})",
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
