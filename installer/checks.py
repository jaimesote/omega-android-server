"""Pre-flight environment, port, dependency, and security checks for Omega Server installer."""

from __future__ import annotations

import errno
import shutil
import socket
import subprocess
import sys
from typing import Any

from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import OmegaPaths, resolve_paths
from omega_server.core.network import can_bind_port, detect_lan_network, find_free_port, is_port_in_use
from omega_server.core.registry import MODULES_BY_ID


def run_preflight(paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Probe device, OS/Termux, LAN IP, root, boot_id, Python version, and binaries."""
    p = paths or resolve_paths()
    caps = detect_capabilities(check_root=True)
    net = detect_lan_network()
    py_ok = sys.version_info >= (3, 11)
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
        "openssl-tool": "openssl",
        "openssl": "openssl",
        "cronie": "crond",
        "mpv": "mpv",
        "termux-api": "termux-battery-status",
    }
    wanted: set[str] = {"openssl-tool"}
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


def _can_bind_udp_port(port: int, host: str = "127.0.0.1", *, allow_eacces: bool = False) -> bool:
    """Return True if a UDP socket can bind (host, port) without conflict."""
    bind_host = host
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((bind_host, 0))
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            bind_host = "0.0.0.0"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((bind_host, int(port)))
            return True
    except OSError as exc:
        if allow_eacces and exc.errno in (errno.EACCES, errno.EPERM):
            return True
        return False


def _is_tcp_port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if a TCP socket can bind (host, port) without conflicting with an existing listener."""
    bind_host = host
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((bind_host, 0))
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            bind_host = "0.0.0.0"
    return can_bind_port(int(port), bind_host, reuse_addr=False) and not is_port_in_use(int(port), "127.0.0.1")


def resolve_non_conflicting_ports(
    selected_modules: set[str],
    *,
    lan_ip: str = "127.0.0.1",
    overrides: dict[str, int] | None = None,
    strict_keys: set[str] | frozenset[str] | None = None,
    ignore_busy_ports: set[int] | frozenset[int] | None = None,
    allow_privileged_dns: bool = False,
    port_base: int | None = None,
) -> dict[str, int]:
    """Assign conflict-free ports for hub and all selected modules.

    Keys listed in ``strict_keys`` represent explicitly requested ports: they are validated and
    reserved first and raise an informative error if invalid, colliding, or already in use.
    Ports listed in ``ignore_busy_ports`` are treated as owned by the current instance during
    pre-stop reinstall validation. Non-strict (automatic) ports fall back automatically.
    """
    ov = overrides or {}
    strict = set(strict_keys or ())
    ignored_busy = set(ignore_busy_ports or ())
    assigned: dict[str, int] = {}
    reserved: set[int] = set()
    base: int | None = None
    if port_base is not None and int(port_base) != 0:
        base_int = int(port_base)
        if not (1024 <= base_int <= 64500):
            raise ValueError("port_base must be between 1024 and 64500.")
        base = base_int

    tcp_specs: list[tuple[str, int, str, int]] = [("hub", 8443, lan_ip, 0)]
    for idx, mid in enumerate(("services", "monitor", "hosts", "netwatch", "speedtest", "wireguard", "ambient"), start=1):
        if mid in selected_modules:
            spec = MODULES_BY_ID[mid]
            tcp_specs.append((mid, spec.default_port or 8080, "127.0.0.1", idx))
    if "adguard" in selected_modules:
        tcp_specs.append(("adguard_admin_loopback", 3000, "127.0.0.1", 8))
        tcp_specs.append(("adguard_admin_https", 8444, lan_ip, 9))

    # Pass 1: validate and reserve explicitly requested TCP ports strictly before auto-allocation.
    for key, _default_port, bind_host, _offset in tcp_specs:
        if key not in strict or key not in ov:
            continue
        pref = int(ov[key])
        if not (1024 <= pref <= 65535):
            raise ValueError(f"Requested port {pref} for '{key}' must be between 1024 and 65535.")
        if pref in reserved:
            raise RuntimeError(
                f"Requested port {pref} for '{key}' conflicts with another explicitly requested port."
            )
        if pref not in ignored_busy and not _is_tcp_port_available(pref, bind_host):
            raise RuntimeError(
                f"Requested port {pref} for '{key}' on {bind_host} is already in use; "
                "free it or omit the explicit port flag to allocate an available port automatically."
            )
        reserved.add(pref)
        assigned[key] = pref

    # Pass 1b: validate and reserve explicitly requested AdGuard UDP DNS port strictly if enabled.
    if "adguard" in selected_modules and "adguard_dns" in strict and "adguard_dns" in ov:
        dns_pref = int(ov["adguard_dns"])
        dns_bind_host = "0.0.0.0" if allow_privileged_dns else lan_ip
        if allow_privileged_dns:
            if not (1 <= dns_pref <= 65535):
                raise ValueError(f"Requested AdGuard DNS port {dns_pref} must be between 1 and 65535.")
        else:
            if dns_pref == 5353:
                raise ValueError("Requested AdGuard DNS port 5353 is reserved for mDNS and cannot be used without root.")
            if not (1024 <= dns_pref <= 65535):
                raise ValueError(f"Requested AdGuard DNS port {dns_pref} must be between 1024 and 65535 without root.")
        if dns_pref in reserved:
            raise RuntimeError(
                f"Requested AdGuard DNS port {dns_pref} conflicts with another explicitly requested port."
            )
        if dns_pref not in ignored_busy and not _can_bind_udp_port(
            dns_pref,
            dns_bind_host,
            allow_eacces=allow_privileged_dns and dns_pref < 1024,
        ):
            raise RuntimeError(
                f"Requested AdGuard DNS UDP port {dns_pref} on {dns_bind_host} is already in use; "
                "free it or omit --adguard-dns-port to allocate an available port automatically."
            )
        reserved.add(dns_pref)
        assigned["adguard_dns"] = dns_pref

    # Pass 2: allocate automatic (non-strict) TCP ports with upward conflict-free fallback.
    for key, default_port, bind_host, base_offset in tcp_specs:
        if key in assigned:
            continue
        pref = int(ov[key]) if key in ov else ((base + base_offset) if base is not None else default_port)
        port = find_free_port(pref, host=bind_host, reserved=reserved)
        reserved.add(port)
        assigned[key] = port

    # Pass 2b: allocate automatic AdGuard UDP DNS port if not already strictly assigned.
    if "adguard" in selected_modules and "adguard_dns" not in assigned:
        default_dns = (base + 10) if base is not None else 5335
        dns_pref = int(ov.get("adguard_dns", default_dns))
        dns_bind_host = "0.0.0.0" if allow_privileged_dns else lan_ip
        if allow_privileged_dns:
            if not (1 <= dns_pref <= 65535):
                dns_pref = default_dns
        else:
            if dns_pref == 5353 or not (1024 <= dns_pref <= 65535):
                dns_pref = 5335 if default_dns == 5353 else default_dns
        while dns_pref <= 65500 and (
            dns_pref in reserved
            or (not allow_privileged_dns and dns_pref == 5353)
            or not _can_bind_udp_port(
                dns_pref,
                dns_bind_host,
                allow_eacces=allow_privileged_dns and dns_pref < 1024,
            )
        ):
            dns_pref += 1
            if not allow_privileged_dns and dns_pref < 1024:
                dns_pref = 5335
        if dns_pref > 65500:
            raise RuntimeError("No free UDP port found for AdGuard DNS.")
        reserved.add(dns_pref)
        assigned["adguard_dns"] = dns_pref

    return assigned
