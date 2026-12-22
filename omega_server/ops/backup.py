"""Safe local configuration backup (excludes secrets by default)."""

from __future__ import annotations

import tarfile
import time
from pathlib import Path

from omega_server.core.config import OmegaPaths, resolve_paths

SECRET_FILENAMES = {"hub.key", "auth.json", "auth.fails.json", ".env", "wireguard.json"}


def create_backup(
    dest_dir: Path | None = None,
    *,
    paths: OmegaPaths | None = None,
    include_secrets: bool = False,
) -> Path:
    p = paths or resolve_paths()
    out_dir = dest_dir or (p.data_dir / "backups")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    archive = out_dir / f"omega-server-backup-{stamp}.tar.gz"

    with tarfile.open(archive, "w:gz") as tar:
        if p.config_dir.is_dir():
            for item in sorted(p.config_dir.iterdir()):
                if not item.is_file():
                    continue
                if not include_secrets and item.name in SECRET_FILENAMES:
                    continue
                tar.add(item, arcname=f"config/{item.name}")
    return archive
