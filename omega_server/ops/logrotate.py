"""eMMC-friendly in-place log rotation & truncation (preserves open inodes)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from omega_server.core.config import OmegaPaths, load_config, resolve_paths


def rotate_logs(paths: OmegaPaths | None = None, *, max_bytes: int | None = None, keep_lines: int | None = None) -> list[str]:
    """Truncate oversized *.log files in place (same inode) after saving a .1 snapshot."""
    p = paths or resolve_paths()
    cfg = load_config(p)
    ops = cfg.get("ops") or {}
    limit = int(max_bytes if max_bytes is not None else ops.get("log_max_bytes", 5 * 1024 * 1024))
    tail_n = int(keep_lines if keep_lines is not None else ops.get("log_keep_lines", 1000))

    rotated: list[str] = []
    if not p.logs_dir.is_dir():
        return rotated

    for log_file in sorted(p.logs_dir.glob("*.log")):
        if log_file.is_symlink() or not log_file.is_file():
            continue
        try:
            st = log_file.stat()
        except OSError:
            continue
        if st.st_size <= limit:
            continue

        backup = log_file.with_name(log_file.name + ".1")
        if backup.is_symlink() or backup.is_dir():
            continue

        tmp_bak: str | None = None
        try:
            lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            kept = "".join(lines[-tail_n:]) if tail_n > 0 else ""

            fd, tmp_bak = tempfile.mkstemp(prefix=f".{log_file.name}.bak.", dir=str(p.logs_dir))
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("".join(lines))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_bak, backup)
            tmp_bak = None

            # Truncate in place so daemons holding open FDs keep writing to the same inode
            with open(log_file, "w", encoding="utf-8") as handle:
                handle.write(kept)
                handle.flush()
            rotated.append(log_file.name)
        except OSError:
            if tmp_bak and os.path.exists(tmp_bak):
                try:
                    os.unlink(tmp_bak)
                except OSError:
                    pass
    return rotated


if __name__ == "__main__":
    items = rotate_logs()
    if items:
        print(f"[logrotate] rotated: {', '.join(items)}")
