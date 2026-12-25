"""Safe local configuration backup & validated restore (excludes secrets by default)."""

from __future__ import annotations

import os
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from omega_server.core.config import OmegaPaths, resolve_paths

SECRET_FILENAMES = {
    "hub.key",
    "auth.json",
    "auth.fails.json",
    ".env",
    "wireguard.json",
    "Caddyfile",
    "AdGuardHome.yaml",
    "AdGuardHome.yaml.bak",
}

MAX_RESTORE_MEMBER_BYTES = 20 * 1024 * 1024  # 20 MiB per restored file


def _is_secret_config_file(name: str) -> bool:
    if name in SECRET_FILENAMES:
        return True
    if name.startswith("AdGuardHome.yaml.corrupt."):
        return True
    low = name.lower()
    return low.endswith(".key") or low.endswith(".pem")


def _atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        if os.name == "posix":
            try:
                os.chmod(path, mode)
            except OSError:
                pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def create_backup(
    dest_dir: Path | None = None,
    *,
    paths: OmegaPaths | None = None,
    include_secrets: bool = False,
) -> Path:
    p = paths or resolve_paths()
    out_dir = Path(dest_dir) if dest_dir is not None else (p.data_dir / "backups")
    existed = out_dir.exists()
    out_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            resolved_out = out_dir.resolve()
            resolved_data = p.data_dir.resolve()
            under_data = resolved_out == resolved_data or resolved_data in resolved_out.parents
        except OSError:
            under_data = dest_dir is None
        if not existed or dest_dir is None or under_data:
            try:
                os.chmod(out_dir, 0o700)
            except OSError:
                pass

    stamp = time.strftime("%Y%m%d-%H%M%S")
    archive = out_dir / f"omega-server-backup-{stamp}.tar.gz"
    suffix = 1
    while archive.exists():
        archive = out_dir / f"omega-server-backup-{stamp}-{suffix}.tar.gz"
        suffix += 1

    fd = os.open(str(archive), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    raw_fh = None
    try:
        if os.name == "posix":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        raw_fh = os.fdopen(fd, "wb")
        with raw_fh:
            with tarfile.open(fileobj=raw_fh, mode="w:gz") as tar:
                if p.config_dir.is_dir():
                    for item in sorted(p.config_dir.iterdir()):
                        if item.is_symlink() or not item.is_file():
                            continue
                        if not include_secrets and _is_secret_config_file(item.name):
                            continue
                        tar.add(item, arcname=f"config/{item.name}", recursive=False)
                speedtest_hist = p.data_dir / "speedtest_history.json"
                if not speedtest_hist.is_symlink() and speedtest_hist.is_file():
                    tar.add(speedtest_hist, arcname="data/speedtest_history.json", recursive=False)
    except BaseException:
        if raw_fh is None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            archive.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if os.name == "posix":
        try:
            os.chmod(archive, 0o600)
        except OSError:
            pass
    return archive


def restore_backup(
    archive_path: Path | str,
    *,
    paths: OmegaPaths | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Strictly validate and safely restore an Omega Server backup archive.

    Only permits regular files at `config/<basename>` (0600) or `data/<basename>` (0644).
    Rejects path traversal (`..`), absolute paths, symlinks, hardlinks, and device/FIFO nodes.
    Creates a pre-restore safety backup before modifying any files unless `dry_run=True`.
    """
    p = paths or resolve_paths()
    archive = Path(archive_path)
    if not archive.exists():
        raise FileNotFoundError(f"Backup archive not found: {archive}")
    if not archive.is_file():
        raise ValueError(f"Backup path is not a regular file: {archive}")

    plan: list[tuple[tarfile.TarInfo, str, Path, int]] = []
    skipped: list[str] = []

    with tarfile.open(archive, mode="r:*") as tar:
        members = tar.getmembers()
        for member in members:
            name = member.name
            if member.issym() or member.islnk() or member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Rejected unsafe archive member (link/device): {name!r}")
            if not name or "\x00" in name or "\\" in name or name.startswith("/"):
                raise ValueError(f"Rejected unsafe archive member path: {name!r}")

            if member.isdir():
                norm_dir = name.rstrip("/")
                if norm_dir in ("config", "data"):
                    skipped.append(name)
                    continue
                raise ValueError(f"Rejected unexpected directory member: {name!r}")

            if not member.isfile():
                raise ValueError(f"Rejected unsupported archive member type: {name!r}")

            parts = name.split("/")
            if len(parts) != 2 or parts[0] not in ("config", "data"):
                raise ValueError(f"Rejected archive member outside config/ or data/: {name!r}")
            bucket, basename = parts[0], parts[1]
            if not basename or basename in (".", "..") or ".." in parts:
                raise ValueError(f"Rejected unsafe archive basename: {name!r}")
            if member.size < 0 or member.size > MAX_RESTORE_MEMBER_BYTES:
                raise ValueError(f"Rejected archive member exceeding size limit ({member.size} bytes): {name!r}")

            root_dir = p.config_dir if bucket == "config" else p.data_dir
            dest = root_dir / basename
            if dest.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink destination: {dest}")
            if dest.is_dir():
                raise ValueError(f"Refusing to overwrite directory destination: {dest}")
            mode = 0o600 if bucket == "config" else 0o644
            plan.append((member, f"{bucket}/{basename}", dest, mode))

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "archive": str(archive),
                "safety_backup": None,
                "restored": [arcname for _, arcname, _, _ in plan],
                "skipped": skipped,
            }

        p.ensure_dirs()
        safety_backup = create_backup(paths=p, include_secrets=True)

        restored: list[str] = []
        for member, arcname, dest, mode in plan:
            extracted = tar.extractfile(member)
            if extracted is None:
                skipped.append(arcname)
                continue
            with extracted:
                data = extracted.read(MAX_RESTORE_MEMBER_BYTES + 1)
            if len(data) > MAX_RESTORE_MEMBER_BYTES:
                raise ValueError(f"Archive member exceeded size limit during extraction: {arcname!r}")
            _atomic_write_bytes(dest, data, mode)
            restored.append(arcname)

    return {
        "ok": True,
        "dry_run": False,
        "archive": str(archive),
        "safety_backup": str(safety_backup),
        "restored": restored,
        "skipped": skipped,
    }
