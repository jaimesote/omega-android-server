"""Optional Telegram Control Bot (M4) — 100% Python stdlib, strict user allowlist, zero GPL deps."""

from __future__ import annotations

import json
import logging
import os
import signal
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from omega_server.core.config import OmegaPaths, load_config, load_env_file, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.modules.hosts import load_hosts, wake_host_by_id
from omega_server.modules.monitor import (
    get_battery_info,
    get_memory_info,
    get_storage_info,
    get_uptime_human,
    sample_cpu_blocking,
)
from omega_server.modules.netwatch import scan_lan_devices
from omega_server.modules.services import list_services_status
from omega_server.modules.watchers.daily_report import build_daily_report

LOG = logging.getLogger("omega.telegram_bot")


def telegram_config_status(cfg: dict[str, Any] | None = None, paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Check whether Telegram bot has both a valid token (.env) and non-empty user allowlist (fail-closed)."""
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    env_vals = load_env_file(paths=p, allowed_keys={"TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"})
    token = (env_vals.get("TELEGRAM_BOT_TOKEN") or os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    ids = allowed_user_ids(c, p)

    missing: list[str] = []
    if not token:
        missing.append("TELEGRAM_BOT_TOKEN")
    if not ids:
        missing.append("allowed_user_ids")
    configured = len(missing) == 0
    reason = "Configured" if configured else f"Telegram bot not configured (missing: {', '.join(missing)})."
    return {
        "configured": configured,
        "has_token": bool(token),
        "allowlist_count": len(ids),
        "missing": missing,
        "reason": reason,
    }


def allowed_user_ids(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> set[str]:
    """Return configured Telegram user ID allowlist (fail-closed: empty set denies everyone).

    Never includes negative group/supergroup chat IDs. Falls back to TELEGRAM_CHAT_ID only
    when config allowed_user_ids is empty and TELEGRAM_CHAT_ID is a positive numeric user ID.
    """
    p = paths or resolve_paths()
    bot_cfg = (cfg.get("modules") or {}).get("telegram_bot") or {}
    ids = {
        val
        for raw in (bot_cfg.get("allowed_user_ids") or [])
        if (val := str(raw).strip()) and not val.startswith("-") and val.isdigit()
    }
    if not ids:
        env_vals = load_env_file(paths=p, allowed_keys={"TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"})
        env_chat = (env_vals.get("TELEGRAM_CHAT_ID") or os.getenv("TELEGRAM_CHAT_ID") or "").strip()
        if env_chat and not env_chat.startswith("-") and env_chat.isdigit():
            ids.add(env_chat)
    return ids


def is_authorized_sender(user_id: str | int | None, chat_id: str | int | None, allowlist: set[str]) -> bool:
    """Fail-closed authorization strictly by sender user_id (never authorizes by chat_id)."""
    _ = chat_id
    if not allowlist:
        return False
    u = str(user_id).strip() if user_id is not None else ""
    return bool(u and not u.startswith("-") and u in allowlist)


def handle_command(
    text: str,
    *,
    user_id: str | int | None,
    chat_id: str | int | None,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
) -> tuple[bool, str]:
    """Process one Telegram bot command safely. Returns (authorized, reply_text)."""
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    lang = normalize_lang(c.get("language"))
    allow = allowed_user_ids(c, p)
    if not is_authorized_sender(user_id, chat_id, allow):
        return False, "Unauthorized."

    raw = str(text or "").strip()
    parts = raw.split()
    cmd = parts[0].split("@", 1)[0].lower() if parts else "/help"
    args = parts[1:]

    if cmd in ("/start", "/help", "/ayuda"):
        if lang == "es":
            return True, (
                "🛰️ Omega Server Bot\n"
                "/help · /ayuda — Ver esta guía\n\nEstado y red\n"
                "/status — Estado de servicios\n"
                "/monitor — CPU, RAM, disco y batería\n"
                "/hosts — Equipos LAN configurados\n"
                "/netwatch — Vecinos en red local\n"
                "/report — Informe diario\n\n"
                "Encender un equipo\n"
                "/wol <id> — Enviar Wake-on-LAN. Usa el ID de /hosts.\n"
                "Ejemplo: /wol pc si el ID es pc. El envío no confirma el arranque."
            )
        return True, (
            "🛰️ Omega Server Bot\n"
            "/help · /ayuda — Show this guide\n\nStatus and network\n"
            "/status — Service status\n"
            "/monitor — CPU, RAM, storage & battery\n"
            "/hosts — Configured LAN hosts\n"
            "/netwatch — LAN neighbor summary\n"
            "/report — Daily digest\n\n"
            "Wake a host\n"
            "/wol <id> — Send Wake-on-LAN using an ID from /hosts.\n"
            "Example: /wol pc if the ID is pc. Sending does not confirm startup."
        )

    if cmd == "/status":
        services = list_services_status(c, p)
        lines = [f"📡 {c.get('server_name', 'Omega Server')} — Status"]
        for s in services:
            icon = "🟢" if s["active"] else "🔴"
            rss = f"{s['rss_mb']}MB" if s["rss_mb"] is not None else "-"
            lines.append(f"{icon} {s['id']} (:{s['port'] or '-'}) RSS {rss}")
        return True, "\n".join(lines)

    if cmd == "/monitor":
        na = "No disponible" if lang == "es" else "Not available"
        cpu = sample_cpu_blocking(window_s=0.2, allow_root=False)
        mem = get_memory_info()
        disk = get_storage_info()
        bat = get_battery_info()
        cpu_s = f"{cpu['usage_pct']}%" if cpu.get("available") and cpu.get("usage_pct") is not None else na
        mem_s = f"{mem['used']}/{mem['total']} ({mem['usage_pct']}%)" if mem.get("available") else na
        disk_s = f"{disk['used']}/{disk['total']} ({disk['usage_pct']}%)" if disk.get("available") else na
        bat_s = f"{bat['percentage']}%" if bat.get("available") and bat.get("percentage") is not None else na
        return True, (
            f"📊 Monitor ({get_uptime_human() or na})\n"
            f"CPU: {cpu_s}\nRAM: {mem_s}\nDisk: {disk_s}\nBattery: {bat_s}"
        )

    if cmd == "/hosts":
        hosts = load_hosts(p)
        if not hosts:
            return True, "No hay equipos configurados." if lang == "es" else "No hosts configured."
        lines = ["⚡ Hosts LAN:"]
        for h in hosts:
            lines.append(f"• {h['id']}: {h['name']} ({h['ip']} · {h['mac']})")
        return True, "\n".join(lines)

    if cmd == "/wol":
        if not args:
            return True, "Uso: /wol <id>" if lang == "es" else "Usage: /wol <host_id>"
        ok, msg = wake_host_by_id(args[0], cfg=c, paths=p)
        return True, f"{'✅' if ok else '❌'} {msg}"

    if cmd == "/netwatch":
        scan = scan_lan_devices(c, p, active_sweep=False)
        if not scan.get("available"):
            return True, "Tabla ARP no disponible." if lang == "es" else "ARP table unavailable."
        return True, (
            f"👁️ LAN ({scan.get('subnet') or '-'}): {scan['total']} devices, "
            f"{scan['unknown_count']} untrusted."
        )

    if cmd == "/report":
        return True, build_daily_report(c, p)

    return True, "Comando desconocido. Usa /help." if lang == "es" else "Unknown command. Use /help."


class StdlibTelegramBot:
    """Strict-TLS stdlib Telegram Bot API long-polling client."""

    def __init__(self, token: str, *, paths: OmegaPaths | None = None) -> None:
        self.token = token.strip()
        self.paths = paths or resolve_paths()
        self._stop = False
        self._ctx = ssl.create_default_context()

    def api_call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 35.0) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        data = urllib.parse.urlencode(params or {}).encode("utf-8") if params else None
        req = urllib.request.Request(url, data=data, headers={"User-Agent": "OmegaServer/1.0"})
        with urllib.request.urlopen(req, context=self._ctx, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def poll_forever(self) -> None:
        offset = 0
        backoff = 2.0
        while not self._stop:
            try:
                cfg = load_config(self.paths)
                allow = allowed_user_ids(cfg, self.paths)
                if not allow:
                    LOG.warning("Telegram bot allowlist is empty (fail-closed); sleeping 30s.")
                    time.sleep(30.0)
                    continue
                res = self.api_call("getUpdates", {"offset": offset, "timeout": 25}, timeout=35.0)
                backoff = 2.0
                for upd in res.get("result") or []:
                    offset = max(offset, int(upd.get("update_id", 0)) + 1)
                    msg = upd.get("message") or {}
                    text = msg.get("text")
                    if not text:
                        continue
                    uid = (msg.get("from") or {}).get("id")
                    cid = (msg.get("chat") or {}).get("id")
                    ok, reply = handle_command(text, user_id=uid, chat_id=cid, cfg=cfg, paths=self.paths)
                    if ok and cid is not None:
                        self.api_call("sendMessage", {"chat_id": str(cid), "text": reply[:4000]}, timeout=10.0)
            except (OSError, urllib.error.URLError, ValueError) as exc:
                LOG.warning("Telegram poll error (%s); retrying in %.0fs", type(exc).__name__, backoff)
                time.sleep(backoff)
                backoff = min(60.0, backoff * 2.0)

    def stop(self) -> None:
        self._stop = True


def main() -> int:
    paths = resolve_paths()
    cfg = load_config(paths)
    st = telegram_config_status(cfg, paths)
    if not st["configured"]:
        print(f"[omega:telegram_bot] {st['reason']} Failing closed.", file=sys.stderr)
        return 1
    env_vals = load_env_file(paths=paths, allowed_keys={"TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"})
    token = (env_vals.get("TELEGRAM_BOT_TOKEN") or os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    bot = StdlibTelegramBot(token, paths=paths)
    signal.signal(signal.SIGTERM, lambda *_: bot.stop())
    signal.signal(signal.SIGINT, lambda *_: bot.stop())
    print("[omega:telegram_bot] starting stdlib HTTPS long-polling bot", flush=True)
    bot.poll_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
