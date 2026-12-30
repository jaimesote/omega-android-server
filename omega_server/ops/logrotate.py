"""eMMC-friendly in-place log rotation & truncation (preserves open inodes)."""

from __future__ import annotations

import os
import tempfile

from omega_server.core.config import OmegaPaths, load_config, resolve_paths


def _tail_start(snapshot, size: int, limit: int, lines: int) -> int:
    """Scan backward in bounded blocks; even one giant line cannot exceed the byte cap."""
    if lines <= 0 or limit <= 0:
        return size
    floor = max(0, size - limit)
    pos = size
    while pos > floor:
        n = min(65536, pos - floor)
        pos -= n
        snapshot.seek(pos)
        block = snapshot.read(n)
        end = n - 1 if pos + n == size and block.endswith(b"\n") else n
        while (end := block.rfind(b"\n", 0, end)) >= 0:
            lines -= 1
            if not lines:
                return pos + end + 1
    return floor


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
            with log_file.open("r+b") as live:
                before = os.fstat(live.fileno())
                if not os.path.samestat(before, st) or before.st_nlink != 1:
                    continue
                fd, tmp_bak = tempfile.mkstemp(prefix=f".{log_file.name}.bak.", dir=p.logs_dir)
                with os.fdopen(fd, "w+b") as snapshot:
                    remaining = before.st_size
                    while remaining:
                        block = live.read(min(65536, remaining))
                        if not block:
                            raise OSError("Source shortened during rotation")
                        snapshot.write(block)
                        remaining -= len(block)
                    snapshot.flush()
                    os.fsync(snapshot.fileno())
                    start = _tail_start(snapshot, before.st_size, limit, tail_n)
                    snapshot.seek(start)

                    def source_unchanged():
                        after = os.fstat(live.fileno())
                        return (os.path.samestat(log_file.stat(), before) and after.st_nlink == 1
                                and after.st_size == before.st_size and after.st_mtime_ns == before.st_mtime_ns)

                    if not source_unchanged():
                        continue
                    os.replace(tmp_bak, backup)
                    tmp_bak = None
                    if not source_unchanged():
                        continue
                    # Preserve the open inode; .1 is durable before rewriting any bytes.
                    live.seek(0)
                    while block := snapshot.read(65536):
                        live.write(block)
                    live.truncate()
                    live.flush()
                    os.fsync(live.fileno())
            rotated.append(log_file.name)
        except OSError:
            pass
        finally:
            if tmp_bak is not None:
                try:
                    os.unlink(tmp_bak)
                except OSError:
                    pass
    return rotated


if __name__ == "__main__":
    items = rotate_logs()
    if items:
        print(f"[logrotate] rotated: {', '.join(items)}")
