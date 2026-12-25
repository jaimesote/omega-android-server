"""Unified authentication: PBKDF2-SHA256 PIN, persistent lockout, Hub SSO v2, and SELinux-safe session_epoch."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from omega_server.core.config import (
    OmegaPaths,
    atomic_write_json,
    atomic_write_text,
    load_json_safe,
    resolve_paths,
)

HUB_COOKIE_NAME = "__Host-omega_sess"
HUB_HEADER = "X-Omega-Hub"
HUB_TOKEN_VERSION = "v2"
HUB_MIN_SECRET = 32
PBKDF2_ITERATIONS = 200_000
LOCKOUT_SECONDS = 60
LOCKOUT_BACKOFF_MULTIPLIERS = (1, 2, 5, 15, 60)
LOCKOUT_MAX_SECONDS = 3600
REBOOT_DRIFT_TOLERANCE_S = 15.0

KERNEL_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_AUTH_THREAD_LOCK = threading.RLock()


def read_kernel_boot_id(path: Path = KERNEL_BOOT_ID_PATH) -> str:
    """Read kernel boot_id; return empty string if SELinux or OS blocks access."""
    try:
        val = path.read_text(encoding="utf-8").strip()
        return val if len(val) >= 16 else ""
    except OSError:
        return ""


def read_boottime_seconds() -> float:
    """Read monotonic seconds since kernel boot (CLOCK_BOOTTIME is not blocked by SELinux)."""
    clk = getattr(time, "CLOCK_BOOTTIME", getattr(time, "CLOCK_MONOTONIC", None))
    if clk is not None:
        try:
            return float(time.clock_gettime(clk))
        except OSError:
            pass
    return float(time.monotonic())


@contextmanager
def _auth_lock(paths: OmegaPaths):
    with _auth_lock_inner(paths):
        yield


@contextmanager
def _auth_lock_inner(paths: OmegaPaths):
    with _AUTH_THREAD_LOCK:
        paths.ensure_dirs()
        if fcntl is None:
            yield
            return
        lock_path = paths.run_dir / "auth.lock"
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        if os.name == "posix":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "r+") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _write_fresh_epoch_locked(paths: OmegaPaths, wall: float, bt: float) -> tuple[str, str]:
    epoch_id = secrets.token_hex(32)
    record = {
        "epoch_id": epoch_id,
        "created_wall": round(wall, 3),
        "created_boottime": round(bt, 3),
        "est_boot_wall": round(wall - bt, 3),
    }
    atomic_write_json(paths.session_epoch_file, record, mode=0o600)
    return epoch_id, "ephemeral_epoch"


def init_session_epoch(
    paths: OmegaPaths | None = None,
    *,
    force_rotate: bool = False,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> tuple[str, str]:
    """Initialize or rotate the session epoch binding.

    - Uses kernel boot_id when readable (returns (boot_id, 'kernel_boot_id')).
    - When SELinux blocks boot_id, maintains a CSPRNG 256-bit epoch in
      session_epoch.json (0600) with CLOCK_BOOTTIME reboot detection.
    - Never uses a constant fallback identifier.
    """
    p = paths or resolve_paths()
    kbid = (boot_id_reader() or "").strip()
    if kbid and not force_rotate:
        return kbid, "kernel_boot_id"
    if kbid and force_rotate:
        # Even when kernel boot_id exists, rotate fallback file if present
        p.session_epoch_file.unlink(missing_ok=True)
        return kbid, "kernel_boot_id"

    wall = float(clock_wall())
    bt = float(clock_boot())
    with _auth_lock(p):
        if force_rotate:
            return _write_fresh_epoch_locked(p, wall, bt)
        existing_val, existing_src = _read_valid_epoch_locked(p, wall, bt)
        if existing_val:
            return existing_val, existing_src
        return _write_fresh_epoch_locked(p, wall, bt)


def _read_valid_epoch_locked(paths: OmegaPaths, wall: float, bt: float) -> tuple[str, str]:
    ep_file = paths.session_epoch_file
    try:
        st = ep_file.stat()
    except OSError:
        return "", "missing"
    if os.name == "posix" and (st.st_mode & 0o077):
        return "", "insecure_permissions"
    data = load_json_safe(ep_file, default=None)
    if not isinstance(data, dict):
        return "", "corrupt"
    epoch_id = str(data.get("epoch_id") or "")
    if len(epoch_id) < HUB_MIN_SECRET:
        return "", "corrupt"
    try:
        created_bt = float(data["created_boottime"])
        est_boot_wall = float(data["est_boot_wall"])
    except (KeyError, TypeError, ValueError):
        return "", "corrupt"

    # Reboot detection: monotonic boottime went backwards OR wall-boottime anchor shifted
    rebooted = (bt < created_bt - 1.0) or (abs((wall - bt) - est_boot_wall) > REBOOT_DRIFT_TOLERANCE_S)
    if rebooted:
        # Rotate immediately so stale pre-reboot tokens can never validate again
        _write_fresh_epoch_locked(paths, wall, bt)
        return "", "reboot_rotated"
    return epoch_id, "ephemeral_epoch"


def resolve_session_epoch(
    paths: OmegaPaths | None = None,
    *,
    create_if_missing: bool = False,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> tuple[str, str]:
    """Resolve active (epoch_value, epoch_source). Fails closed on verify if missing/insecure."""
    p = paths or resolve_paths()
    kbid = (boot_id_reader() or "").strip()
    if kbid:
        return kbid, "kernel_boot_id"

    wall = float(clock_wall())
    bt = float(clock_boot())
    with _auth_lock(p):
        val, src = _read_valid_epoch_locked(p, wall, bt)
        if val:
            return val, src
        if create_if_missing and src in ("missing", "reboot_rotated"):
            return _write_fresh_epoch_locked(p, wall, bt)
        return "", src


def hash_pin(pin: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations).hex()


def validate_pin_format(pin: str, *, min_length: int = 6) -> tuple[bool, str]:
    """Canonical PIN validation shared across installer, CLI, and Hub Web UI.

    Rejects leading/trailing whitespace and control characters so every accepted PIN
    can be entered identically via CLI and browser without silent trimming mismatches.
    """
    if not isinstance(pin, str):
        return False, "PIN must be a string."
    if pin != pin.strip():
        return False, "PIN cannot start or end with whitespace."
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in pin):
        return False, "PIN cannot contain control characters."
    if len(pin) < min_length:
        return False, f"PIN must be at least {min_length} characters long."
    return True, "OK"


def set_pin(pin: str, *, paths: OmegaPaths | None = None, min_length: int = 6) -> tuple[bool, str]:
    """Hash and atomically persist a new Hub PIN (0600)."""
    ok_fmt, msg_fmt = validate_pin_format(pin, min_length=min_length)
    if not ok_fmt:
        return False, msg_fmt
    p = paths or resolve_paths()
    salt = secrets.token_bytes(16)
    record = {
        "kdf": "pbkdf2_hmac_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "pin_salt": salt.hex(),
        "pin_hash": hash_pin(pin, salt, PBKDF2_ITERATIONS),
        "updated_at": int(time.time()),
    }
    with _auth_lock(p):
        atomic_write_json(p.auth_file, record, mode=0o600)
        atomic_write_json(
            p.auth_fails_file,
            {"count": 0, "blocked_until": 0.0, "lockout_strikes": 0},
            mode=0o600,
        )
    return True, "PIN updated."


def has_pin(paths: OmegaPaths | None = None) -> bool:
    p = paths or resolve_paths()
    rec = load_json_safe(p.auth_file, default={})
    return isinstance(rec, dict) and bool(rec.get("pin_hash")) and bool(rec.get("pin_salt"))


def _compute_lockout_duration(lockout_strikes: int, base_seconds: int = LOCKOUT_SECONDS) -> int:
    idx = min(max(1, int(lockout_strikes)) - 1, len(LOCKOUT_BACKOFF_MULTIPLIERS) - 1)
    base = max(1, int(base_seconds))
    duration = base * LOCKOUT_BACKOFF_MULTIPLIERS[idx]
    return min(max(LOCKOUT_MAX_SECONDS, base), duration)


def verify_pin(
    pin: str,
    *,
    paths: OmegaPaths | None = None,
    max_attempts: int = 5,
    lockout_seconds: int = LOCKOUT_SECONDS,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify PIN in constant time with disk-persisted brute-force exponential lockout."""
    p = paths or resolve_paths()
    current_time = time.time() if now is None else float(now)
    with _auth_lock(p):
        fails = load_json_safe(
            p.auth_fails_file,
            default={"count": 0, "blocked_until": 0.0, "lockout_strikes": 0},
        )
        count = int(fails.get("count", 0)) if isinstance(fails, dict) else 0
        blocked_until = float(fails.get("blocked_until", 0.0)) if isinstance(fails, dict) else 0.0
        lockout_strikes = max(0, int(fails.get("lockout_strikes", 0))) if isinstance(fails, dict) else 0

        if current_time < blocked_until:
            wait = max(1, int(blocked_until - current_time))
            return False, f"Too many attempts. Wait {wait}s."

        rec = load_json_safe(p.auth_file, default={})
        if not isinstance(rec, dict) or not rec.get("pin_hash") or not rec.get("pin_salt"):
            return False, "No PIN configured."

        try:
            salt = bytes.fromhex(rec["pin_salt"])
            iterations = int(rec.get("iterations", PBKDF2_ITERATIONS))
            computed = hash_pin(str(pin), salt, iterations)
            matched = hmac.compare_digest(computed, str(rec["pin_hash"]))
        except (ValueError, TypeError):
            matched = False

        if matched:
            if count or blocked_until or lockout_strikes:
                atomic_write_json(
                    p.auth_fails_file,
                    {"count": 0, "blocked_until": 0.0, "lockout_strikes": 0},
                    mode=0o600,
                )
            return True, "OK"

        count += 1
        if count >= max_attempts:
            lockout_strikes += 1
            duration = _compute_lockout_duration(lockout_strikes, lockout_seconds)
            blocked_until = current_time + duration
            atomic_write_json(
                p.auth_fails_file,
                {"count": 0, "blocked_until": blocked_until, "lockout_strikes": lockout_strikes},
                mode=0o600,
            )
            return False, f"Too many attempts. Locked for {duration}s."
        atomic_write_json(
            p.auth_fails_file,
            {"count": count, "blocked_until": 0.0, "lockout_strikes": lockout_strikes},
            mode=0o600,
        )
        return False, "Invalid PIN."


def generate_hub_keys(paths: OmegaPaths | None = None, *, rotate: bool = False) -> dict[str, str]:
    """Ensure ~/.config/omega-server/hub.key (0600) exists with HUB_KEY and HUB_PROVENANCE."""
    p = paths or resolve_paths()
    p.ensure_dirs()
    if not rotate:
        existing = read_hub_secrets(p)
        if existing is not None:
            return {
                "HUB_KEY": existing["key"].decode("ascii"),
                "HUB_PROVENANCE": existing["provenance"].decode("ascii"),
            }
    hub_key = secrets.token_hex(32)
    hub_prov = secrets.token_hex(32)
    content = (
        "# Omega Server Hub SSO keys (0600 — rotate HUB_KEY to revoke all sessions)\n"
        f"HUB_KEY={hub_key}\n"
        f"HUB_PROVENANCE={hub_prov}\n"
    )
    atomic_write_text(p.hub_key_file, content, mode=0o600)
    if rotate:
        init_session_epoch(p, force_rotate=True)
    return {"HUB_KEY": hub_key, "HUB_PROVENANCE": hub_prov}


def read_hub_secrets(paths: OmegaPaths | None = None) -> dict[str, bytes] | None:
    """Read hub.key fail-closed: rejects missing file, open permissions (>0600), or short keys."""
    p = paths or resolve_paths()
    key_path = p.hub_key_file
    try:
        st = key_path.stat()
    except OSError:
        return None
    if os.name == "posix" and (st.st_mode & 0o077):
        return None
    try:
        raw = key_path.read_text(encoding="utf-8")
    except OSError:
        return None
    vals: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        vals[k.strip()] = v.strip()
    key = vals.get("HUB_KEY", "")
    prov = vals.get("HUB_PROVENANCE", "")
    if len(key) < HUB_MIN_SECRET or len(prov) < HUB_MIN_SECRET:
        return None
    return {"key": key.encode("ascii"), "provenance": prov.encode("ascii")}


def _format_https_origin(host: str, port: int) -> str:
    clean_host = (host or "").strip()
    if not clean_host:
        return ""
    return f"https://{clean_host}" if int(port) == 443 else f"https://{clean_host}:{int(port)}"


def expected_hub_origin(cfg: dict[str, Any], environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    override = (env.get("OMEGA_HUB_ORIGIN") or "").strip().rstrip("/")
    if override:
        return override
    net = cfg.get("network") or {}
    lan_ip = (net.get("lan_ip") or "").strip()
    hub_port = int(net.get("hub_port") or 8443)
    if not lan_ip:
        return ""
    return _format_https_origin(lan_ip, hub_port)


def allowed_hub_origins(cfg: dict[str, Any], environ: dict[str, str] | None = None) -> set[str]:
    """Return all allowed HTTPS Hub origins matching TLS SANs (LAN IP, localhost, 127.0.0.1)."""
    env = os.environ if environ is None else environ
    override = (env.get("OMEGA_HUB_ORIGIN") or "").strip().rstrip("/")
    if override:
        return {override}
    net = cfg.get("network") or {}
    lan_ip = (net.get("lan_ip") or "").strip()
    hub_port = int(net.get("hub_port") or 8443)
    if not lan_ip:
        return set()
    return {
        _format_https_origin(lan_ip, hub_port),
        _format_https_origin("localhost", hub_port),
        _format_https_origin("127.0.0.1", hub_port),
    }


def _expand_origin_candidates(expected_origin: str | Iterable[str] | dict[str, Any]) -> set[str]:
    if isinstance(expected_origin, dict):
        return allowed_hub_origins(expected_origin)
    if isinstance(expected_origin, str):
        exp = expected_origin.strip().rstrip("/")
        if not exp:
            return set()
        candidates = {exp}
        parsed = urlsplit(exp)
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme == "https" and host:
            is_ip_or_local = host == "localhost"
            if not is_ip_or_local:
                try:
                    ipaddress.IPv4Address(host)
                    is_ip_or_local = True
                except ValueError:
                    is_ip_or_local = False
            if is_ip_or_local:
                port = parsed.port or 443
                candidates.add(_format_https_origin("localhost", port))
                candidates.add(_format_https_origin("127.0.0.1", port))
        return candidates
    return {str(item).strip().rstrip("/") for item in expected_origin if str(item).strip()}


def hub_origin_ok(handler: Any, expected_origin: str | Iterable[str] | dict[str, Any]) -> bool:
    """Strict CSRF check: exact Origin match against allowed origins and reject Sec-Fetch-Site: cross-site."""
    candidates = _expand_origin_candidates(expected_origin)
    if not candidates or handler is None:
        return False
    sfs = (handler.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sfs and sfs not in ("same-origin", "none"):
        return False
    origin = (handler.headers.get("Origin") or "").strip().rstrip("/")
    if not origin or origin == "null":
        return False
    return any(hmac.compare_digest(origin, cand) for cand in candidates)


def check_csrf(handler: Any, cfg: dict[str, Any], *, environ: dict[str, str] | None = None) -> bool:
    """Validate Origin and Sec-Fetch-Site against allowed_hub_origins(cfg)."""
    return hub_origin_ok(handler, allowed_hub_origins(cfg, environ=environ))


def issue_hub_token(
    *,
    paths: OmegaPaths | None = None,
    ttl_seconds: int = 8 * 3600,
    now: float | None = None,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> str:
    """Issue stateless HMAC-SHA256 v2 token bound to expiry and kernel boot_id or CSPRNG session_epoch."""
    p = paths or resolve_paths()
    sec = read_hub_secrets(p)
    if sec is None:
        raise RuntimeError("Hub keys unavailable or insecure permissions.")
    epoch_val, epoch_src = resolve_session_epoch(
        p,
        create_if_missing=True,
        boot_id_reader=boot_id_reader,
        clock_wall=clock_wall,
        clock_boot=clock_boot,
    )
    if not epoch_val:
        raise RuntimeError(f"Session epoch unavailable ({epoch_src}); failing closed.")
    expiry = int((clock_wall() if now is None else now) + int(ttl_seconds))
    msg = f"{HUB_TOKEN_VERSION}:{expiry}:{epoch_src}:{epoch_val}"
    sig = hmac.new(sec["key"], msg.encode("ascii"), "sha256").hexdigest()
    return f"{HUB_TOKEN_VERSION}.{expiry}.{sig}"


def verify_hub_token(
    token: str,
    *,
    paths: OmegaPaths | None = None,
    now: float | None = None,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> bool:
    p = paths or resolve_paths()
    sec = read_hub_secrets(p)
    if sec is None or not token or len(token) > 200:
        return False
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != HUB_TOKEN_VERSION or not parts[1].isdigit():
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
    expiry = int(parts[1])
    current = int(clock_wall() if now is None else now)
    if expiry < current:
        return False
    msg = f"{parts[0]}:{parts[1]}:{epoch_src}:{epoch_val}"
    expected = hmac.new(sec["key"], msg.encode("ascii"), "sha256").hexdigest()
    return hmac.compare_digest(parts[2], expected)


def cookie_from_header(cookie_header: str | None, name: str = HUB_COOKIE_NAME) -> str:
    for item in (cookie_header or "").split(";"):
        k, sep, v = item.strip().partition("=")
        if sep and k == name:
            return v
    return ""


def hub_gate(
    handler: Any,
    *,
    paths: OmegaPaths | None = None,
    now: float | None = None,
    boot_id_reader: Callable[[], str] = read_kernel_boot_id,
    clock_wall: Callable[[], float] = time.time,
    clock_boot: Callable[[], float] = read_boottime_seconds,
) -> str:
    """Classify an incoming request against Hub SSO (fail-closed)."""
    sec = read_hub_secrets(paths)
    if sec is None:
        return "invalid"
    prov_hdr = ((handler.headers.get(HUB_HEADER) if handler is not None else "") or "").strip()
    if not prov_hdr:
        return "invalid"
    if not hmac.compare_digest(prov_hdr.encode("utf-8", "ignore"), sec["provenance"]):
        return "invalid"
    cookie_hdr = handler.headers.get("Cookie") if handler is not None else ""
    token = cookie_from_header(cookie_hdr, HUB_COOKIE_NAME)
    if verify_hub_token(
        token,
        paths=paths,
        now=now,
        boot_id_reader=boot_id_reader,
        clock_wall=clock_wall,
        clock_boot=clock_boot,
    ):
        return "ok"
    return "anonymous"


def make_hub_set_cookie(token: str, ttl_seconds: int = 8 * 3600) -> str:
    return (
        f"{HUB_COOKIE_NAME}={token}; Path=/; Max-Age={int(ttl_seconds)}; "
        "Secure; HttpOnly; SameSite=Strict"
    )


def make_hub_clear_cookie() -> str:
    return f"{HUB_COOKIE_NAME}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
