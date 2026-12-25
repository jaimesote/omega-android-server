"""Device, Termux, Android, root, boot_id, and binary capability probing (read-only)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from omega_server.core.auth import read_kernel_boot_id
from omega_server.core.network import detect_lan_network


def _run_quick(cmd: list[str], timeout: float = 2.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def normalize_arch(machine: str | None = None) -> str:
    raw = (machine or platform.machine() or "").lower()
    if raw in ("aarch64", "arm64"):
        return "arm64"
    if raw.startswith("armv7") or raw == "arm":
        return "armv7"
    if raw in ("x86_64", "amd64"):
        return "amd64"
    if raw in ("i386", "i686", "x86"):
        return "386"
    return raw or "unknown"


def probe_root_available(timeout: float = 2.0) -> bool:
    """Non-blocking probe: never runs sudo and never hangs waiting for a prompt."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    su_bin = shutil.which("su")
    if not su_bin:
        return False
    # On non-Android Linux desktops, plain `su -c` prompts for a password; only probe su on Termux/Android.
    if not (os.environ.get("TERMUX_VERSION") or Path("/system/bin/getprop").is_file()):
        return False
    try:
        proc = subprocess.run(
            [su_bin, "-c", "id -u"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode == 0 and proc.stdout.strip().splitlines()[-1:] == ["0"]
    except (OSError, subprocess.SubprocessError):
        return False


def _is_readable(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            handle.read(16)
        return True
    except OSError:
        return False


@dataclass
class DeviceCapabilities:
    is_termux: bool
    is_android: bool
    android_version: str
    device_model: str
    os_name: str
    kernel: str
    arch: str
    cpu_cores: int
    has_root: bool
    can_read_boot_id: bool
    session_epoch_mode: str
    can_read_proc_stat: bool
    can_read_proc_loadavg: bool
    can_read_sysfs_battery: bool
    can_read_thermals: bool
    can_read_arp: bool
    has_termux_api: bool
    has_termux_boot_dir: bool
    lan_ip: str
    lan_subnet: str
    gateway: str
    wifi_interface: str
    binaries: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def advisories(self) -> list[str]:
        notes: list[str] = []
        if self.is_android:
            try:
                major = int(self.android_version.split(".", 1)[0])
            except ValueError:
                major = 0
            if major >= 12:
                notes.append("android12_phantom_killer")
            notes.append("android_disable_battery_optimization")
        if not self.has_root:
            notes.append("no_root_mode")
        if not self.can_read_boot_id:
            notes.append("boot_id_ephemeral_epoch_fallback")
        if not self.binaries.get("caddy", False):
            notes.append("caddy_not_installed_using_python_tls_proxy")
        if self.is_termux and not self.has_termux_api:
            notes.append("termux_api_recommended")
        return notes


def detect_capabilities(*, check_root: bool = True) -> DeviceCapabilities:
    prefix = os.environ.get("PREFIX", "")
    is_termux = bool(os.environ.get("TERMUX_VERSION")) or "com.termux" in prefix or Path("/data/data/com.termux/files/usr").is_dir()

    rc_rel, android_ver = _run_quick(["getprop", "ro.build.version.release"])
    is_android = is_termux or (rc_rel == 0 and bool(android_ver))

    if is_android:
        _, brand = _run_quick(["getprop", "ro.product.brand"])
        _, model = _run_quick(["getprop", "ro.product.model"])
        brand_s = brand.strip()
        model_s = model.strip()
        if brand_s and model_s:
            if model_s.lower().startswith(brand_s.lower()):
                device_model = model_s
            else:
                device_model = f"{brand_s.capitalize()} {model_s}"
        else:
            device_model = model_s or brand_s.capitalize() or "Android Device"
        os_name = f"Android {android_ver}" if android_ver else "Android"
    else:
        device_model = platform.node() or "Linux Host"
        os_name = _read_os_release() or f"{platform.system()} {platform.release()}"

    try:
        kernel = os.uname().release
    except (AttributeError, OSError):
        kernel = platform.release()
    arch = normalize_arch()
    cores = os.cpu_count() or 1
    has_root = probe_root_available() if check_root else False
    can_boot_id = bool(read_kernel_boot_id())

    bins_to_check = (
        "python3",
        "caddy",
        "openssl",
        "crond",
        "crontab",
        "flock",
        "curl",
        "ssh",
        "sshd",
        "ping",
        "ip",
        "termux-wake-lock",
        "termux-battery-status",
        "git",
    )
    binaries = {name: bool(shutil.which(name)) for name in bins_to_check}
    binaries["adguardhome"] = bool(shutil.which("AdGuardHome") or shutil.which("adguardhome"))

    can_thermals = any(
        _is_readable(str(z / "temp"))
        for z in sorted(Path("/sys/class/thermal").glob("thermal_zone*"))[:5]
    ) if Path("/sys/class/thermal").is_dir() else False

    net = detect_lan_network()

    return DeviceCapabilities(
        is_termux=is_termux,
        is_android=is_android,
        android_version=android_ver,
        device_model=device_model,
        os_name=os_name,
        kernel=kernel,
        arch=arch,
        cpu_cores=cores,
        has_root=has_root,
        can_read_boot_id=can_boot_id,
        session_epoch_mode="kernel_boot_id" if can_boot_id else "ephemeral_epoch",
        can_read_proc_stat=_is_readable("/proc/stat"),
        can_read_proc_loadavg=_is_readable("/proc/loadavg"),
        can_read_sysfs_battery=_is_readable("/sys/class/power_supply/battery/capacity"),
        can_read_thermals=can_thermals,
        can_read_arp=_is_readable("/proc/net/arp"),
        has_termux_api=binaries.get("termux-battery-status", False),
        has_termux_boot_dir=(Path.home() / ".termux" / "boot").is_dir(),
        lan_ip=net["lan_ip"],
        lan_subnet=net["lan_subnet"],
        gateway=net["gateway"],
        wifi_interface=net["interface"],
        binaries=binaries,
    )


def _read_os_release() -> str:
    path = Path("/etc/os-release")
    if not path.is_file():
        return ""
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return ""
