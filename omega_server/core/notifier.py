"""Optional notification layer (local log + stdlib Telegram HTTPS delivery)."""

from __future__ import annotations

import logging
import os
import ssl
import urllib.parse
import urllib.request
from typing import Any

from omega_server.core.config import OmegaPaths, load_env_file, resolve_paths

LOG = logging.getLogger("omega.notifier")


class Notifier:
    """Send notifications to local log and optionally to Telegram via stdlib urllib."""

    def __init__(self, paths: OmegaPaths | None = None) -> None:
        self.paths = paths or resolve_paths()
        load_env_file(paths=self.paths, allowed_keys={"TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"})

    @property
    def telegram_configured(self) -> bool:
        return bool(os.getenv("TELEGRAM_BOT_TOKEN")) and bool(os.getenv("TELEGRAM_CHAT_ID"))

    def send(
        self,
        text: str,
        *,
        parse_mode: str | None = None,
        retries: int = 3,
        timeout: float = 10.0,
    ) -> bool:
        """Deliver notification. Always logs locally; sends to Telegram if configured."""
        LOG.info("Notification: %s", text.replace("\n", " | ")[:240])
        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        if not token or not chat_id:
            return True  # Local-only mode succeeds cleanly

        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text[:4000]}
        if parse_mode:
            payload["parse_mode"] = parse_mode
        data = urllib.parse.urlencode(payload).encode("utf-8")

        ssl_ctx = ssl.create_default_context()
        for attempt in range(max(1, retries)):
            try:
                with urllib.request.urlopen(url, data=data, timeout=timeout, context=ssl_ctx) as resp:
                    if resp.status == 200:
                        return True
            except Exception as exc:
                LOG.warning("Telegram send attempt %d/%d failed: %s", attempt + 1, retries, type(exc).__name__)
        return False
