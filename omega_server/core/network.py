"""Portable LAN/RFC1918 networking helpers (no hardcoded IPs)."""

from __future__ import annotations

import errno
import ipaddress
import re
import socket
import struct
import subprocess
from typing import Iterable

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def is_private_lan_ip(address: str) -> bool:
    """Return True only for usable RFC1918 private IPv4 addresses."""
    if not isinstance(address, str):
        return False
    try:
        addr = ipaddress.IPv4Address(address.strip())
    except ValueError:
        return False
    return any(addr in net for net in RFC1918_NETWORKS) and not addr.is_loopback and not addr.is_multicast


def validate_private_subnet(subnet: str) -> ipaddress.IPv4Network:
    """Validate and normalize a private IPv4 CIDR network (/8 through /30)."""
    try:
        net = ipaddress.IPv4Network(str(subnet).strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 CIDR subnet: {subnet!r}") from exc
    if not any(net.subnet_of(priv) for priv in RFC1918_NETWORKS):
        raise ValueError("Subnet must be inside RFC1918 private IPv4 space.")
    if net.is_loopback or net.is_multicast or not (8 <= net.prefixlen <= 30):
        raise ValueError("Subnet prefix must be between /8 and /30.")
    return net


def is_ip_in_subnet(address: str, subnet: str) -> bool:
    """Return True if IPv4 address belongs to the approved private subnet."""
    try:
        addr = ipaddress.IPv4Address(address.strip())
        net = validate_private_subnet(subnet)
        return addr in net
    except ValueError:
        return False


def detect_default_gateway() -> tuple[str, str]:
    """Detect (gateway_ip, interface_name) from Linux routing tables without hardcoded IPs."""
    # 1. Try `ip route show default`
    try:
        proc = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                m_gw = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", line)
                m_dev = re.search(r"\bdev\s+(\S+)", line)
                if m_gw and is_private_lan_ip(m_gw.group(1)):
                    return m_gw.group(1), (m_dev.group(1) if m_dev else "")
    except (OSError, subprocess.SubprocessError):
        pass

    # 2. Fallback: parse /proc/net/route (works even without iproute2)
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as handle:
            next(handle, None)
            for line in handle:
                parts = line.split()
                if len(parts) < 3:
                    continue
                iface, dest, gw_hex = parts[0], parts[1], parts[2]
                if dest == "00000000" and gw_hex != "00000000":
                    gw_bytes = bytes.fromhex(gw_hex)
                    gw_ip = socket.inet_ntoa(gw_bytes[::-1])
                    if is_private_lan_ip(gw_ip):
                        return gw_ip, iface
    except (OSError, ValueError):
        pass

    return "", ""


def get_interface_ipv4(interface: str) -> tuple[bool, str]:
    """Query interface IPv4 via SIOCGIFADDR (avoids netlink SELinux restrictions on Android)."""
    if not interface:
        return False, ""
    try:
        import fcntl
    except ImportError:
        return False, ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            req = struct.pack("256s", interface.encode("utf-8", "ignore")[:15])
            info = fcntl.ioctl(probe, 0x8915, req)  # SIOCGIFADDR
            ip_str = socket.inet_ntoa(info[20:24])
            return True, (ip_str if is_private_lan_ip(ip_str) else "")
    except OSError as exc:
        if exc.errno in (errno.EADDRNOTAVAIL, errno.ENODEV):
            return True, ""
        return False, ""


def _get_interface_prefixlen(interface: str) -> int:
    """Query IPv4 netmask via SIOCGIFNETMASK and convert to CIDR prefix length (fallback 24)."""
    if not interface:
        return 24
    try:
        import fcntl
    except ImportError:
        return 24
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            req = struct.pack("256s", interface.encode("utf-8", "ignore")[:15])
            info = fcntl.ioctl(probe, 0x891B, req)  # SIOCGIFNETMASK
            mask = socket.inet_ntoa(info[20:24])
            return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except (OSError, ValueError):
        return 24


def list_ipv4_interfaces() -> list[tuple[str, str, int]]:
    """List (iface, ipv4, prefixlen) tuples for non-loopback IPv4 interfaces."""
    found: list[tuple[str, str, int]] = []
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                if not m:
                    continue
                iface, ip_str, prefix = m.group(1), m.group(2), int(m.group(3))
                if ip_str != "127.0.0.1":
                    found.append((iface, ip_str, prefix))
    except (OSError, subprocess.SubprocessError):
        pass
    # Fallback when `ip addr` / NETLINK_ROUTE is blocked (e.g. Android 14 SELinux)
    if not found:
        for cand_iface in ("wlan0", "wlan1", "eth0", "eth1"):
            checked, ip_str = get_interface_ipv4(cand_iface)
            if checked and ip_str:
                found.append((cand_iface, ip_str, _get_interface_prefixlen(cand_iface)))
    return found


def detect_lan_network(
    *,
    preferred_interface: str = "",
    approved_subnet: str = "",
    gateway_hint: str = "",
) -> dict[str, str]:
    """Detect local LAN IP, CIDR subnet, gateway, and Wi-Fi/LAN interface dynamically.

    Never returns cellular CGNAT/public IPs as LAN IP; falls back safely to 127.0.0.1.
    """
    gw_ip, gw_iface = detect_default_gateway()
    if not gw_ip and gateway_hint and is_private_lan_ip(gateway_hint):
        gw_ip = gateway_hint

    ifaces = list_ipv4_interfaces()

    def _allowed(addr: str) -> bool:
        if not is_private_lan_ip(addr):
            return False
        if approved_subnet:
            return is_ip_in_subnet(addr, approved_subnet)
        return True

    # Prefer Wi-Fi or wired LAN interfaces over cellular (rmnet/ccmni/pdp/wwan) or VPN (tun/wg)
    def _rank(iface: str) -> int:
        low = iface.lower()
        if preferred_interface and iface == preferred_interface:
            return 0
        if low.startswith(("wlan", "wl", "eth", "en", "usb", "br")):
            return 1
        if gw_iface and iface == gw_iface and not low.startswith(("rmnet", "ccmni", "pdp", "wwan", "tun", "wg")):
            return 2
        if low.startswith(("rmnet", "ccmni", "pdp", "wwan", "tun", "wg", "tailscale", "docker")):
            return 9
        return 5

    ranked = sorted(ifaces, key=lambda item: _rank(item[0]))
    for iface, ip_str, prefix in ranked:
        if _rank(iface) >= 9:
            continue
        if _allowed(ip_str):
            net = ipaddress.IPv4Interface(f"{ip_str}/{prefix}").network
            return {
                "lan_ip": ip_str,
                "lan_subnet": str(net),
                "gateway": gw_ip or str(next(net.hosts(), "")),
                "interface": iface,
            }

    # Fallback: SIOCGIFADDR on preferred/common Wi-Fi interfaces (Android SELinux-safe)
    for cand_iface in filter(None, (preferred_interface, gw_iface, "wlan0", "eth0")):
        checked, ip_str = get_interface_ipv4(cand_iface)
        if checked and ip_str and _allowed(ip_str):
            prefix = _get_interface_prefixlen(cand_iface)
            net = ipaddress.IPv4Interface(f"{ip_str}/{prefix}").network
            return {
                "lan_ip": ip_str,
                "lan_subnet": approved_subnet or str(net),
                "gateway": gw_ip or str(next(net.hosts(), "")),
                "interface": cand_iface,
            }

    # Fallback: UDP route probe to detected gateway (never 8.8.8.8 which could route over cellular)
    if gw_ip:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.connect((gw_ip, 80))
                ip_str = sock.getsockname()[0]
                if _allowed(ip_str):
                    net = ipaddress.IPv4Interface(f"{ip_str}/24").network
                    return {
                        "lan_ip": ip_str,
                        "lan_subnet": approved_subnet or str(net),
                        "gateway": gw_ip,
                        "interface": gw_iface or preferred_interface or "wlan0",
                    }
        except OSError:
            pass

    return {
        "lan_ip": "127.0.0.1",
        "lan_subnet": approved_subnet or "",
        "gateway": gw_ip,
        "interface": preferred_interface or "wlan0",
    }


def is_port_in_use(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    """Return True if a TCP listener responds on (host, port)."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def can_bind_port(port: int, host: str = "127.0.0.1", *, reuse_addr: bool = True) -> bool:
    """Return True if we can currently bind and listen on (host, port) without conflict."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if reuse_addr:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, int(port)))
            sock.listen(1)
            return True
    except OSError:
        return False


def find_free_port(preferred: int, *, host: str = "127.0.0.1", reserved: Iterable[int] = ()) -> int:
    """Return preferred port if free and unreserved, else scan upward in unprivileged range."""
    taken = set(int(p) for p in reserved)
    candidate = max(1024, min(65000, int(preferred)))
    bind_host = host
    # If target LAN IP is not currently assigned on a local NIC (e.g. pre-configuring static IP),
    # probe port availability on 0.0.0.0 instead of failing with EADDRNOTAVAIL.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((bind_host, 0))
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            bind_host = "0.0.0.0"
    for port in range(candidate, 65500):
        if port not in taken and can_bind_port(port, bind_host, reuse_addr=False) and not is_port_in_use(port, "127.0.0.1"):
            return port
    raise RuntimeError(f"No free TCP port found starting from {preferred} on {host}")


def compute_broadcast(subnet: str) -> str:
    """Compute broadcast address for a private IPv4 CIDR."""
    return str(validate_private_subnet(subnet).broadcast_address)


def send_wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> tuple[bool, str]:
    """Send a Wake-on-LAN magic packet using Python stdlib raw UDP socket (zero pip deps)."""
    clean_mac = re.sub(r"[:\-.]", "", str(mac or "").strip())
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", clean_mac):
        return False, f"Invalid MAC address: {mac!r}"
    try:
        ipaddress.IPv4Address(broadcast)
    except ValueError:
        return False, f"Invalid broadcast IPv4 address: {broadcast!r}"
    if not (1 <= int(port) <= 65535):
        return False, f"Invalid UDP port: {port!r}"
    payload = bytes.fromhex("FF" * 6 + clean_mac * 16)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(payload, (broadcast, int(port)))
        return True, f"Magic packet sent to {mac} via {broadcast}:{port}"
    except OSError as exc:
        return False, str(exc)
