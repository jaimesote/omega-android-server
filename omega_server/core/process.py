"""Process verification (/proc), single-instance flock locks, RSS telemetry, and SELinux-safe manual stops."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from omega_server.core.auth import read_boottime_seconds, read_kernel_boot_id, resolve_session_epoch
from omega_server.core.config import OmegaPaths, atomic_write_text, resolve_paths

_SERVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _validate_service_id(service_id: str) -> str:
    if not isinstance(service_id, str) or not _SERVICE_ID_RE.fullmatch(service_id):
        raise ValueError(f"Invalid service identifier: {service_id!r}")
    return service_id


def stop_marker_path(service_id: str, paths: OmegaPaths | None = None) -> Path:
    p = paths or resolve_paths()
    return p.stops_dir / _validate_service_id(service_id)


def is_manually_stopped(
    service_id: str,
    paths: OmegaPaths | None = None,
    *,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> bool:
    """Return True if service was manually stopped during the current boot/session epoch."""
    p = paths or resolve_paths()
    marker = stop_marker_path(service_id, p)
    try:
        saved = marker.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return False
    epoch_val, epoch_src = resolve_session_epoch(
        p,
        create_if_missing=False,
        boot_id_reader=boot_id_reader,
        clock_wall=clock_wall,
        clock_boot=clock_boot,
    )
    if not epoch_val:
        return False
    return saved == f"{epoch_src}:{epoch_val}"


def set_manual_stop(
    service_id: str,
    stopped: bool,
    paths: OmegaPaths | None = None,
    *,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> None:
    p = paths or resolve_paths()
    p.ensure_dirs()
    marker = stop_marker_path(service_id, p)
    if not stopped:
        marker.unlink(missing_ok=True)
        return
    epoch_val, epoch_src = resolve_session_epoch(
        p,
        create_if_missing=True,
        boot_id_reader=boot_id_reader,
        clock_wall=clock_wall,
        clock_boot=clock_boot,
    )
    if not epoch_val:
        raise OSError(f"Cannot resolve session epoch ({epoch_src}) to record manual stop.")
    atomic_write_text(marker, f"{epoch_src}:{epoch_val}", mode=0o600)


@contextmanager
def named_lock(name: str, paths: OmegaPaths | None = None, *, blocking: bool = True) -> Iterator[bool]:
    """Cross-process POSIX flock in state/run/<name>.lock."""
    p = paths or resolve_paths()
    p.ensure_dirs()
    safe = _validate_service_id(name)
    lock_path = p.run_dir / f"{safe}.lock"
    if fcntl is None:
        yield True
        return
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    if os.name == "posix":
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
    with os.fdopen(fd, "r+") as handle:
        try:
            fcntl.flock(handle.fileno(), flags)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _env_matches_config_dir(pid: int, config_dir: Path | None, proc_root: Path = Path("/proc")) -> bool:
    """When config_dir is given, ensure we only match processes belonging to THIS isolated instance."""
    if config_dir is None:
        return True
    try:
        raw_env = (proc_root / str(pid) / "environ").read_bytes()
    except OSError:
        return True
    target = f"OMEGA_CONFIG_DIR={config_dir}".encode("utf-8")
    return target in raw_env.split(b"\x00")


def find_module_pids(
    entrypoint: str,
    *,
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    config_dir: Path | None = None,
    include_self: bool = False,
) -> list[tuple[int, int]]:
    """Return sorted [(pid, starttime)] for live Python processes running `-m <entrypoint>`."""
    my_uid = os.getuid() if (uid is None and hasattr(os, "getuid")) else uid
    my_pid = os.getpid()
    found: list[tuple[int, int]] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if not include_self and pid == my_pid:
            continue
        try:
            if my_uid is not None and entry.stat().st_uid != my_uid:
                continue
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen < 0:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) < 20 or fields[0] == "Z":
                continue
            starttime = int(fields[19])
            raw_cmd = (entry / "cmdline").read_bytes()
        except (OSError, ValueError):
            continue
        if not raw_cmd:
            continue
        argv = [a.decode("utf-8", "surrogateescape") for a in raw_cmd.split(b"\x00") if a]
        if len(argv) < 3:
            continue
        exe = os.path.basename(argv[0])
        if not re.fullmatch(r"python3?(\.\d+)*", exe):
            continue
        for idx in range(1, len(argv) - 1):
            if argv[idx] == "-m" and argv[idx + 1] == entrypoint:
                if _env_matches_config_dir(pid, config_dir, proc_root):
                    found.append((starttime, pid))
                break
    return [(pid, st) for st, pid in sorted(found)]


def find_binary_pids(
    binary_name: str,
    *,
    match_arg: str = "",
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
) -> list[tuple[int, int]]:
    my_uid = os.getuid() if (uid is None and hasattr(os, "getuid")) else uid
    my_pid = os.getpid()
    found: list[tuple[int, int]] = []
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
            rparen = stat_txt.rfind(")")
            if rparen < 0:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) < 20 or fields[0] == "Z":
                continue
            starttime = int(fields[19])
            raw_cmd = (entry / "cmdline").read_bytes()
        except (OSError, ValueError):
            continue
        if not raw_cmd:
            continue
        argv = [a.decode("utf-8", "surrogateescape") for a in raw_cmd.split(b"\x00") if a]
        if not argv or os.path.basename(argv[0]) != binary_name:
            continue
        if match_arg and not any(match_arg in arg for arg in argv[1:]):
            continue
        found.append((starttime, pid))
    return [(pid, st) for st, pid in sorted(found)]


def read_process_rss_mb(pid: int, proc_root: Path = Path("/proc")) -> float | None:
    """Read resident set size (MB) of pid from /proc/<pid>/status."""
    try:
        for line in (proc_root / str(pid) / "status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 2)
    except (OSError, ValueError, IndexError):
        pass
    return None


def _pid_is_alive_non_zombie(pid: int, proc_root: Path = Path("/proc")) -> bool:
    """Return True only if pid exists and is NOT a terminated zombie ('Z')."""
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    rp = raw.rfind(")")
    if rp < 0:
        return True
    fields = raw[rp + 2 :].split()
    return bool(fields) and fields[0] != "Z"


def terminate_pids(pids: list[int], *, grace_seconds: float = 3.0) -> bool:
    live = list(dict.fromkeys(int(p) for p in pids))
    if not live:
        return True
    for pid in live:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + max(0.2, grace_seconds)
    while time.monotonic() < deadline:
        remaining = [pid for pid in live if _pid_is_alive_non_zombie(pid)]
        if not remaining:
            return True
        time.sleep(0.1)

    for pid in live:
        if _pid_is_alive_non_zombie(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    time.sleep(0.2)
    return not any(_pid_is_alive_non_zombie(pid) for pid in live)


def spawn_module(
    entrypoint: str,
    *,
    service_id: str,
    paths: OmegaPaths,
    extra_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.Popen:
    """Spawn a detached Python module writing stdout/stderr to state/logs/<service_id>.log."""
    paths.ensure_dirs()
    log_path = paths.logs_dir / f"{_validate_service_id(service_id)}.log"
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    repo_str = str(paths.repo_dir)
    env["PYTHONPATH"] = f"{repo_str}:{existing_pp}" if existing_pp else repo_str
    env["OMEGA_REPO_DIR"] = repo_str
    env["OMEGA_CONFIG_DIR"] = str(paths.config_dir)
    env["OMEGA_DATA_DIR"] = str(paths.data_dir)
    env["OMEGA_STATE_DIR"] = str(paths.state_dir)
    if extra_env:
        env.update(extra_env)

    cmd = [sys.executable, "-m", entrypoint, *(extra_args or [])]
    with open(log_path, "a", encoding="utf-8") as log_file:
        return subprocess.Popen(
            cmd,
            cwd=repo_str,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=log_file,
            start_new_session=True,
            close_fds=True,
        )
