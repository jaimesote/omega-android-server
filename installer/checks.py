"""Pre-flight environment, port, dependency, and security checks for Omega Server installer."""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Any

from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import OmegaPaths, resolve_paths
from omega_server.core.network import detect_lan_network, find_free_port
from omega_server.core.registry import MODULES_BY_ID


def run_preflight(paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Probe device, OS/Termux, LAN IP, root, boot_id, Python version, and binaries."""
    p = paths or resolve_paths()
    caps = detect_capabilities(check_root=True)
    net = detect_lan_network()
    py_ok = sys.version_info >= (3, 9)
    return {
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_ok": py_ok,
        "capabilities": caps.to_dict(),
        "advisories": caps.advisories(),
        "network": net,
        "paths": {
            "repo_dir": str(p.repo_dir),
            "config_dir": str(p.config_dir),
            "data_dir": str(p.data_dir),
            "state_dir": str(p.state_dir),
        },
    }


def missing_termux_packages(selected_modules: set[str]) -> list[str]:
    """Return Termux packages recommended for selected modules that are not currently on PATH."""
    pkg_to_bin = {
        "caddy": "caddy",
        "openssl": "openssl",
        "cronie": "crond",
        "mpv": "mpv",
        "termux-api": "termux-battery-status",
    }
    wanted: set[str] = {"openssl"}
    for mid in selected_modules:
        spec = MODULES_BY_ID.get(mid)
        if spec:
            wanted.update(spec.termux_packages)
    missing: list[str] = []
    for pkg in sorted(wanted):
        binary = pkg_to_bin.get(pkg, pkg)
        if not shutil.which(binary):
            missing.append(pkg)
    return missing


def install_termux_packages(packages: list[str]) -> tuple[bool, str]:
    """Install requested Termux packages using `pkg` (Termux user-space only; never sudo)."""
    if not packages:
        return True, "No missing packages."
    pkg_bin = shutil.which("pkg")
    if not pkg_bin:
        return False, "Not running inside Termux (`pkg` command not found); install dependencies manually."
    proc = subprocess.run([pkg_bin, "install", "-y", *packages], capture_output=True, text=True, timeout=300)
    if proc.returncode == 0:
        return True, f"Installed Termux packages: {', '.join(packages)}"
    return False, (proc.stderr or proc.stdout or "pkg install failed").strip()


def resolve_non_conflicting_ports(
    selected_modules: set[str],
    *,
    lan_ip: str = "127.0.0.1",
    overrides: dict[str, int] | None = None,
) -> dict[str, int]:
    """Assign conflict-free unprivileged ports for hub and all selected modules."""
    ov = overrides or {}
    assigned: dict[str, int] = {}
    reserved: set[int] = set()

    def _alloc(key: str, default_port: int, bind_host: str) -> int:
        pref = int(ov.get(key, default_port))
        port = find_free_port(pref, host=bind_host, reserved=reserved)
        reserved.add(port)
        assigned[key] = port
        return port

    _alloc("hub", 8443, lan_ip)
    for mid in ("services", "monitor", "hosts", "netwatch", "speedtest", "wireguard", "ambient"):
        if mid in selected_modules:
            spec = MODULES_BY_ID[mid]
            _alloc(mid, spec.default_port or 8080, "127.0.0.1")

    if "adguard" in selected_modules:
        _alloc("adguard_admin_loopback", 3000, "127.0.0.1")
        _alloc("adguard_admin_https", 8444, lan_ip)
        dns_pref = int(ov.get("adguard_dns", 5335))
        if dns_pref == 5353 or dns_pref < 1024:
            dns_pref = 5335
        while dns_pref in reserved or dns_pref == 5353:
            dns_pref += 1
        reserved.add(dns_pref)
        assigned["adguard_dns"] = dns_pref

    return assigned
