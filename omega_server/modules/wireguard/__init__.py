"""WireGuard Manager (M4 + M8 hardening): explicit profile-only vs authorized local-interface reconciliation.

Never claims a peer is active or revoked in the kernel solely from a JSON change:
  - In default `profile_only` mode (`apply_to_interface=False`): manages X25519 keys, client `.conf`
    templates, offline local SVG QR codes, and expiration records without touching any OS interface.
  - In opt-in `local_interface` mode (`apply_to_interface=True`): reconciles pending additions,
    removals, and expired guest peers against an existing authorized local WireGuard interface via
    `wg set` (honoring `OMEGA_WG_BIN` for isolated test doubles), tracking per-peer `sync_state`
    (`pending_apply`, `applied`, `apply_failed`, `pending_revoke`, `revoke_failed`) and never hiding
    kernel/permission errors.
"""

from __future__ import annotations

import base64
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.auth import expected_hub_origin, hub_origin_ok
from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import (
    OmegaPaths,
    atomic_write_json,
    load_config,
    load_json_safe,
    resolve_paths,
)
from omega_server.core.i18n import normalize_lang
from omega_server.core.network import validate_private_subnet
from omega_server.core.qrcode_svg import make_qr_svg
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)

PEER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,43}=$")
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}:\d{1,5}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$")

DEFAULT_WG_STATE: dict[str, Any] = {
    "schema_version": 2,
    "interface": "wg0",
    "apply_to_interface": False,
    "endpoint": "",
    "server_public_key": "",
    "subnet": "10.66.66.0/24",
    "dns": "10.66.66.1",
    "allowed_ips": "0.0.0.0/0, ::/0",
    "persistent_keepalive": 25,
    "peers": [],
}


def find_wg_binary() -> str | None:
    """Locate `wg` executable (supports OMEGA_WG_BIN override for isolated test doubles)."""
    override = (os.environ.get("OMEGA_WG_BIN") or "").strip()
    if override:
        p = Path(override).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        return None
    return shutil.which("wg")


def wg_store_file(paths: OmegaPaths) -> Path:
    return paths.config_dir / "wireguard.json"


def _normalize_peer_record(peer: dict[str, Any], apply_enabled: bool) -> dict[str, Any]:
    rec = dict(peer)
    default_state = "pending_apply" if apply_enabled else "profile_only"
    rec.setdefault("sync_state", default_state)
    rec.setdefault("last_sync_error", "")
    rec.setdefault("last_synced_at", None)
    rec.setdefault("revoked", False)
    return rec


def load_wg_store(paths: OmegaPaths | None = None) -> dict[str, Any]:
    p = paths or resolve_paths()
    raw = load_json_safe(wg_store_file(p), default=DEFAULT_WG_STATE)
    if not isinstance(raw, dict):
        raw = dict(DEFAULT_WG_STATE)
    merged = {**DEFAULT_WG_STATE, **raw}
    merged["apply_to_interface"] = bool(merged.get("apply_to_interface", False))
    peers = merged.get("peers")
    if not isinstance(peers, list):
        peers = []
    merged["peers"] = [_normalize_peer_record(item, merged["apply_to_interface"]) for item in peers if isinstance(item, dict)]
    return merged


def save_wg_store(data: dict[str, Any], paths: OmegaPaths | None = None) -> None:
    p = paths or resolve_paths()
    p.ensure_dirs()
    to_save = dict(data)
    to_save["schema_version"] = 2
    atomic_write_json(wg_store_file(p), to_save, mode=0o600)


def generate_wg_keypair() -> tuple[str, str, str]:
    """Generate a genuine X25519 WireGuard keypair (private_b64, public_b64, provider)."""
    wg_bin = find_wg_binary()
    if wg_bin:
        try:
            priv = subprocess.run([wg_bin, "genkey"], capture_output=True, text=True, timeout=5)
            if priv.returncode == 0 and WG_KEY_RE.fullmatch(priv.stdout.strip()):
                priv_key = priv.stdout.strip()
                pub = subprocess.run([wg_bin, "pubkey"], input=priv_key + "\n", capture_output=True, text=True, timeout=5)
                if pub.returncode == 0 and WG_KEY_RE.fullmatch(pub.stdout.strip()):
                    return priv_key, pub.stdout.strip(), "wg"
        except (OSError, subprocess.SubprocessError):
            pass

    openssl = shutil.which("openssl")
    if openssl:
        gen = subprocess.run(
            [openssl, "genpkey", "-algorithm", "X25519", "-outform", "DER"],
            capture_output=True,
            timeout=5,
        )
        if gen.returncode == 0 and len(gen.stdout) >= 32:
            raw_priv = gen.stdout[-32:]
            pub = subprocess.run(
                [openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                input=gen.stdout,
                capture_output=True,
                timeout=5,
            )
            if pub.returncode == 0 and len(pub.stdout) >= 32:
                raw_pub = pub.stdout[-32:]
                return (
                    base64.b64encode(raw_priv).decode("ascii"),
                    base64.b64encode(raw_pub).decode("ascii"),
                    "openssl-x25519",
                )

    raise RuntimeError("Neither 'wg' nor 'openssl' (X25519) is available to generate WireGuard keys.")


def _next_peer_ip(store: dict[str, Any]) -> str:
    net = validate_private_subnet(str(store.get("subnet") or "10.66.66.0/24"))
    used = {str(p.get("address", "")).split("/")[0] for p in store.get("peers") or []}
    hosts_iter = net.hosts()
    next(hosts_iter, None)  # Reserve first usable host (.1) for VPN server/gateway
    for host in hosts_iter:
        cand = str(host)
        if cand not in used:
            return f"{cand}/32"
    raise ValueError("No free IP addresses left in configured WireGuard subnet.")


def read_live_wg_telemetry(interface: str = "wg0") -> dict[str, Any]:
    """Read real `wg show <iface> dump` stats if available; never fabricate handshake data."""
    if not IFACE_RE.fullmatch(interface):
        return {"available": False, "source": "invalid_interface", "error": "Invalid interface name.", "peers": {}}
    wg_bin = find_wg_binary()
    if not wg_bin:
        return {"available": False, "source": "wg_not_installed", "error": "wg binary not installed.", "peers": {}}
    try:
        proc = subprocess.run([wg_bin, "show", interface, "dump"], capture_output=True, text=True, timeout=3)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return {"available": False, "source": "permission_or_down", "error": err, "peers": {}}
        lines = proc.stdout.strip().splitlines()
        if not lines:
            return {"available": False, "source": "empty", "error": "Empty wg dump output.", "peers": {}}
        live_peers: dict[str, dict[str, Any]] = {}
        for line in lines[1:]:
            cols = line.split("\t")
            if len(cols) >= 7:
                pub = cols[0]
                live_peers[pub] = {
                    "endpoint": cols[2] if cols[2] != "(none)" else None,
                    "allowed_ips": cols[3],
                    "latest_handshake": int(cols[4]) if cols[4].isdigit() else 0,
                    "rx_bytes": int(cols[5]) if cols[5].isdigit() else 0,
                    "tx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
                }
        return {"available": True, "source": "wg_dump", "error": "", "peers": live_peers}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "source": "unavailable", "error": str(exc), "peers": {}}


def _run_wg_set_peer(wg_bin: str, iface: str, pubkey: str, address: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [wg_bin, "set", iface, "peer", pubkey, "allowed-ips", address],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return True, ""
        return False, (proc.stderr or proc.stdout or f"wg set exited {proc.returncode}").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def _run_wg_remove_peer(wg_bin: str, iface: str, pubkey: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [wg_bin, "set", iface, "peer", pubkey, "remove"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return True, ""
        return False, (proc.stderr or proc.stdout or f"wg remove exited {proc.returncode}").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def reconcile_interface(paths: OmegaPaths | None = None, *, now: int | None = None) -> dict[str, Any]:
    """Reconcile stored peer state against an existing local WireGuard interface when authorized.

    - In `profile_only` mode (`apply_to_interface=False`): performs NO OS changes and reports
      honestly that profiles are local-only.
    - In `local_interface` mode (`apply_to_interface=True`): verifies `wg` and interface access,
      applies pending peers, revokes pending/expired peers, and preserves failed entries with
      exact error diagnostics for retry.
    """
    p = paths or resolve_paths()
    store = load_wg_store(p)
    ts = int(time.time()) if now is None else int(now)

    if not store.get("apply_to_interface", False):
        return {
            "mode": "profile_only",
            "ok": True,
            "interface": store["interface"],
            "applied": [],
            "revoked": [],
            "failed": [],
            "notice": "Profile-only mode: changes are stored in wireguard.json and NOT applied to a kernel interface.",
        }

    iface = str(store.get("interface") or "wg0")
    if not IFACE_RE.fullmatch(iface):
        return {"mode": "local_interface", "ok": False, "interface": iface, "applied": [], "revoked": [], "failed": ["invalid_interface"], "error": "Invalid interface name."}

    wg_bin = find_wg_binary()
    if not wg_bin:
        err = "wg binary not installed; cannot apply peers to local interface."
        for peer in store["peers"]:
            if peer["sync_state"] in ("pending_apply", "pending_revoke"):
                peer["last_sync_error"] = err
        save_wg_store(store, p)
        return {"mode": "local_interface", "ok": False, "interface": iface, "applied": [], "revoked": [], "failed": [p_i["name"] for p_i in store["peers"]], "error": err}

    live = read_live_wg_telemetry(iface)
    if not live["available"]:
        err = f"Interface '{iface}' unavailable ({live['source']}: {live.get('error', '')})."
        for peer in store["peers"]:
            if peer["sync_state"] in ("pending_apply", "pending_revoke"):
                peer["sync_state"] = "apply_failed" if peer["sync_state"] == "pending_apply" else "revoke_failed"
                peer["last_sync_error"] = err
        save_wg_store(store, p)
        return {"mode": "local_interface", "ok": False, "interface": iface, "applied": [], "revoked": [], "failed": [p_i["name"] for p_i in store["peers"] if p_i["sync_state"] in ("apply_failed", "revoke_failed")], "error": err}

    live_pubkeys = set((live.get("peers") or {}).keys())
    applied: list[str] = []
    revoked: list[str] = []
    failed: list[dict[str, str]] = []
    kept_peers: list[dict[str, Any]] = []

    for peer in store["peers"]:
        # Auto-mark expired guests as pending_revoke
        exp = peer.get("expires_at")
        if peer.get("is_guest") and exp is not None and int(exp) <= ts and not peer.get("revoked"):
            peer["revoked"] = True
            peer["sync_state"] = "pending_revoke"

        if peer.get("revoked") or peer["sync_state"] in ("pending_revoke", "revoke_failed"):
            if peer["public_key"] not in live_pubkeys:
                # Already absent on live interface -> revocation confirmed
                revoked.append(peer["name"])
                continue
            ok_rm, err_rm = _run_wg_remove_peer(wg_bin, iface, peer["public_key"])
            if ok_rm:
                revoked.append(peer["name"])
                continue
            peer["sync_state"] = "revoke_failed"
            peer["last_sync_error"] = err_rm
            failed.append({"name": peer["name"], "action": "revoke", "error": err_rm})
            kept_peers.append(peer)
            continue

        # Non-revoked peer: ensure present on live interface
        if peer["public_key"] in live_pubkeys and peer["sync_state"] == "applied":
            peer["last_sync_error"] = ""
            kept_peers.append(peer)
            continue

        ok_set, err_set = _run_wg_set_peer(wg_bin, iface, peer["public_key"], peer["address"])
        if ok_set:
            peer["sync_state"] = "applied"
            peer["last_sync_error"] = ""
            peer["last_synced_at"] = ts
            applied.append(peer["name"])
        else:
            peer["sync_state"] = "apply_failed"
            peer["last_sync_error"] = err_set
            failed.append({"name": peer["name"], "action": "apply", "error": err_set})
        kept_peers.append(peer)

    store["peers"] = kept_peers
    save_wg_store(store, p)
    return {
        "mode": "local_interface",
        "ok": len(failed) == 0,
        "interface": iface,
        "applied": applied,
        "revoked": revoked,
        "failed": failed,
        "notice": "Reconciled with local WireGuard interface." if not failed else "Partial reconciliation: some operations failed and remain pending retry.",
    }


def update_wg_settings(payload: dict[str, Any], paths: OmegaPaths | None = None) -> dict[str, Any]:
    p = paths or resolve_paths()
    store = load_wg_store(p)
    if "interface" in payload:
        iface = str(payload["interface"] or "").strip()
        if not IFACE_RE.fullmatch(iface):
            raise ValueError("Invalid WireGuard interface name.")
        store["interface"] = iface
    if "apply_to_interface" in payload:
        new_apply = bool(payload["apply_to_interface"])
        store["apply_to_interface"] = new_apply
        for peer in store["peers"]:
            if new_apply and peer["sync_state"] == "profile_only":
                peer["sync_state"] = "pending_apply"
            elif not new_apply and peer["sync_state"] in ("pending_apply", "apply_failed"):
                peer["sync_state"] = "profile_only"
                peer["last_sync_error"] = ""
    if "endpoint" in payload:
        ep = str(payload["endpoint"] or "").strip()
        if ep and not ENDPOINT_RE.fullmatch(ep):
            raise ValueError("Endpoint must be host:port (e.g. vpn.example.com:51820).")
        store["endpoint"] = ep
    if "server_public_key" in payload:
        spk = str(payload["server_public_key"] or "").strip()
        if spk and not WG_KEY_RE.fullmatch(spk):
            raise ValueError("Invalid WireGuard server_public_key (expected 44-char base64).")
        store["server_public_key"] = spk
    if "subnet" in payload:
        store["subnet"] = str(validate_private_subnet(str(payload["subnet"])))
    if "dns" in payload:
        dns_val = str(payload["dns"] or "").strip()
        if dns_val:
            ipaddress.ip_address(dns_val)
        store["dns"] = dns_val
    save_wg_store(store, p)
    return store


def create_peer(
    name: str,
    *,
    is_guest: bool = False,
    ttl_hours: int | None = None,
    paths: OmegaPaths | None = None,
) -> dict[str, Any]:
    clean_name = str(name or "").strip()
    if not PEER_NAME_RE.fullmatch(clean_name):
        raise ValueError("Peer name must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$.")
    p = paths or resolve_paths()
    store = load_wg_store(p)
    if any(peer["name"].lower() == clean_name.lower() for peer in store["peers"]):
        raise ValueError(f"Peer '{clean_name}' already exists.")

    priv_key, pub_key, provider = generate_wg_keypair()
    addr = _next_peer_ip(store)
    now = int(time.time())
    expires_at: int | None = None
    if is_guest:
        raw_ttl = 24 if ttl_hours is None or ttl_hours == "" else ttl_hours
        if isinstance(raw_ttl, bool):
            raise ValueError("ttl_hours must be an integer between 1 and 720.")
        try:
            hrs = int(raw_ttl)
        except (TypeError, ValueError) as exc:
            raise ValueError("ttl_hours must be an integer between 1 and 720.") from exc
        hrs = max(1, min(720, hrs))
        expires_at = now + hrs * 3600

    apply_mode = bool(store.get("apply_to_interface", False))
    peer = {
        "name": clean_name,
        "public_key": pub_key,
        "private_key": priv_key,
        "key_provider": provider,
        "address": addr,
        "is_guest": bool(is_guest),
        "created_at": now,
        "expires_at": expires_at,
        "sync_state": "pending_apply" if apply_mode else "profile_only",
        "last_sync_error": "",
        "last_synced_at": None,
        "revoked": False,
    }
    store["peers"].append(peer)
    save_wg_store(store, p)

    if apply_mode:
        reconcile_interface(p, now=now)
        refreshed = load_wg_store(p)
        found = next((x for x in refreshed["peers"] if x["name"] == clean_name), peer)
        return found
    return peer


def delete_peer(name: str, paths: OmegaPaths | None = None) -> tuple[bool, str]:
    """Delete local profile (profile_only) or revoke peer on interface before deleting (local_interface).

    In local_interface mode, if kernel revocation fails, the peer is NOT silently dropped;
    it remains tracked as `revoke_failed` and returns (False, error_message).
    """
    p = paths or resolve_paths()
    store = load_wg_store(p)
    target = next((peer for peer in store["peers"] if peer["name"] == name), None)
    if target is None:
        return False, "Peer not found."

    if not store.get("apply_to_interface", False):
        store["peers"] = [peer for peer in store["peers"] if peer["name"] != name]
        save_wg_store(store, p)
        return True, "Local profile removed (profile-only mode: no kernel interface modified)."

    target["revoked"] = True
    target["sync_state"] = "pending_revoke"
    save_wg_store(store, p)
    rec = reconcile_interface(p)
    if name in rec.get("revoked", []):
        return True, f"Peer '{name}' revoked on interface '{store['interface']}' and removed."
    err = rec.get("error") or "; ".join(f["error"] for f in rec.get("failed", []) if isinstance(f, dict)) or "Interface revocation failed."
    return False, f"Revocation pending/failed on interface '{store['interface']}': {err}"


def sweep_expired_guests(paths: OmegaPaths | None = None, *, now: int | None = None) -> dict[str, Any]:
    """Sweep expired temporary guests honestly distinguishing profile removal vs kernel revocation."""
    p = paths or resolve_paths()
    store = load_wg_store(p)
    ts = int(time.time()) if now is None else int(now)

    if not store.get("apply_to_interface", False):
        removed: list[str] = []
        kept: list[dict[str, Any]] = []
        for peer in store["peers"]:
            exp = peer.get("expires_at")
            if peer.get("is_guest") and exp is not None and int(exp) <= ts:
                removed.append(peer["name"])
            else:
                kept.append(peer)
        if removed:
            store["peers"] = kept
            save_wg_store(store, p)
        return {
            "mode": "profile_only",
            "removed": removed,
            "removed_profiles": removed,
            "revoked_on_interface": [],
            "failed_revocations": [],
            "notice": "Expired guest profiles removed from wireguard.json only (profile-only mode).",
        }

    rec = reconcile_interface(p, now=ts)
    failed_rev = [f for f in rec.get("failed", []) if isinstance(f, dict) and f.get("action") == "revoke"]
    return {
        "mode": "local_interface",
        "removed": rec.get("revoked", []),
        "removed_profiles": [],
        "revoked_on_interface": rec.get("revoked", []),
        "failed_revocations": failed_rev,
        "error": rec.get("error", ""),
        "notice": rec.get("notice", ""),
    }


def render_client_conf(peer: dict[str, Any], store: dict[str, Any]) -> str:
    dns_line = f"DNS = {store['dns']}\n" if store.get("dns") else ""
    ep = store.get("endpoint") or "YOUR_VPN_HOST:51820"
    srv_pub = store.get("server_public_key") or "REPLACE_WITH_SERVER_PUBLIC_KEY"
    keepalive = int(store.get("persistent_keepalive") or 25)
    allowed = store.get("allowed_ips") or "0.0.0.0/0, ::/0"
    return (
        "[Interface]\n"
        f"PrivateKey = {peer['private_key']}\n"
        f"Address = {peer['address']}\n"
        f"{dns_line}\n"
        "[Peer]\n"
        f"PublicKey = {srv_pub}\n"
        f"Endpoint = {ep}\n"
        f"AllowedIPs = {allowed}\n"
        f"PersistentKeepalive = {keepalive}\n"
    )


def _public_peer_view(peer: dict[str, Any], live_map: dict[str, Any]) -> dict[str, Any]:
    live = live_map.get(peer["public_key"])
    return {
        "name": peer["name"],
        "public_key": peer["public_key"],
        "address": peer["address"],
        "is_guest": bool(peer.get("is_guest", False)),
        "created_at": peer.get("created_at"),
        "expires_at": peer.get("expires_at"),
        "sync_state": peer.get("sync_state", "profile_only"),
        "last_sync_error": peer.get("last_sync_error", ""),
        "last_synced_at": peer.get("last_synced_at"),
        "revoked": bool(peer.get("revoked", False)),
        "present_on_interface": live is not None,
        "live": live,
    }


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "WireGuard Manager", "Gestor WireGuard")
    close_aria = "Cerrar QR" if lang == "es" else "Close QR"
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  label.fld{{display:flex;flex-direction:column;gap:4px;font-size:.78rem;color:var(--omega-text-muted);min-width:0}}
  .qr-box{{background:#fff;border-radius:12px;padding:12px;width:244px;height:244px;margin:0 auto;display:flex;align-items:center;justify-content:center}}
  .qr-box svg{{width:220px;height:220px;display:block}}
  .qr-actions{{display:flex;gap:8px;flex-wrap:wrap;justify-content:center}}
  pre.conf-box{{background:var(--omega-surface-inset);border:1px solid var(--omega-border);border-radius:10px;padding:12px;overflow-x:auto;font-size:.78rem;color:#cbd5e1}}
</style>
</head>
<body>
<div class="omega-container">
  <div class="omega-topbar">
    <a class="omega-back" href="/">← <span data-en="Back to Hub" data-es="Volver al Hub">Back to Hub</span></a>
    <div class="omega-lang-switch" role="group" aria-label="Language">
      <button id="lang-en" type="button">EN</button>
      <button id="lang-es" type="button">ES</button>
    </div>
  </div>
  <header class="omega-header">
    <div>
      <h1>🔐 <span data-en="WireGuard Manager" data-es="Gestor WireGuard">WireGuard Manager</span></h1>
      <p data-en="Manage local client profiles & QR codes or reconcile against an authorized local wg interface" data-es="Gestiona perfiles locales y códigos QR o reconcilia con una interfaz local wg autorizada"></p>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <button id="reconcileBtn" class="omega-btn omega-btn--ghost" type="button">🔄 <span data-en="Reconcile" data-es="Reconciliar">Reconcile</span></button>
      <button id="sweepBtn" class="omega-btn omega-btn--ghost" type="button">🧹 <span data-en="Sweep Expired" data-es="Limpiar caducados">Sweep Expired</span></button>
    </div>
  </header>

  <main class="omega-main">
    <section class="omega-card">
      <div class="omega-card-header">
        <strong data-en="Mode, Endpoint & Live Interface Status" data-es="Modo, Endpoint y Estado de Interfaz">Server Status</strong>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <span id="wgModeBadge" class="omega-badge omega-badge--blue">...</span>
          <span id="wgLiveBadge" class="omega-badge omega-badge--muted">...</span>
        </div>
      </div>
      <p id="wgModeNote" style="font-size:.82rem;color:var(--omega-text-muted)"></p>
      <form id="cfgForm" class="form-grid">
        <label class="fld"><span data-en="Interface" data-es="Interfaz">Interface</span><input id="cIface" class="omega-input" placeholder="wg0" maxlength="15"></label>
        <label class="fld"><span data-en="Public Endpoint (host:port)" data-es="Endpoint público (host:puerto)">Endpoint</span><input id="cEp" class="omega-input" placeholder="vpn.example.com:51820"></label>
        <label class="fld"><span data-en="Server Public Key" data-es="Clave pública del servidor">Server Public Key</span><input id="cPub" class="omega-input" placeholder="base64...="></label>
        <label class="fld"><span data-en="VPN Subnet" data-es="Subred VPN">VPN Subnet</span><input id="cSub" class="omega-input" placeholder="10.66.66.0/24"></label>
        <label class="fld"><span>DNS</span><input id="cDns" class="omega-input" placeholder="10.66.66.1"></label>
        <label class="fld"><span data-en="Management Mode" data-es="Modo de gestión">Mode</span>
          <select id="cApply" class="omega-input">
            <option value="false" data-en="Profile-only (JSON/QR)" data-es="Solo perfiles (JSON/QR)">Profile-only (JSON/QR)</option>
            <option value="true" data-en="Local interface (wg set)" data-es="Interfaz local (wg set)">Local interface (wg set)</option>
          </select>
        </label>
        <div style="display:flex;align-items:flex-end"><button class="omega-btn" type="submit" style="width:100%" data-en="Save Settings" data-es="Guardar ajustes">Save Settings</button></div>
      </form>
    </section>

    <section class="omega-card">
      <div class="omega-card-header"><strong data-en="Create Peer or Temporary Guest" data-es="Crear peer o invitado temporal">Create Peer</strong></div>
      <form id="peerForm" class="form-grid">
        <label class="fld"><span data-en="Peer Name" data-es="Nombre del peer">Peer Name</span><input id="pName" class="omega-input" required placeholder="phone-guest"></label>
        <label class="fld"><span data-en="Type" data-es="Tipo">Type</span>
          <select id="pType" class="omega-input">
            <option value="perm" data-en="Permanent" data-es="Permanente">Permanent</option>
            <option value="guest" data-en="Temporary Guest" data-es="Invitado temporal">Temporary Guest</option>
          </select>
        </label>
        <label class="fld"><span data-en="Guest TTL (hours)" data-es="Validez invitado (horas)">TTL (h)</span><input id="pTtl" class="omega-input" type="number" min="1" max="720" value="24"></label>
        <div style="display:flex;align-items:flex-end"><button class="omega-btn omega-btn--green" type="submit" style="width:100%" data-en="Generate Peer & QR" data-es="Generar peer y QR">Generate Peer</button></div>
      </form>
    </section>

    <section id="qrCard" class="omega-card" hidden>
      <div class="omega-card-header">
        <strong id="qrTitle">QR</strong>
        <button id="closeQrBtn" class="omega-btn omega-btn--ghost" type="button" aria-label="{html.escape(close_aria)}" title="{html.escape(close_aria)}">✕</button>
      </div>
      <div id="qrSvgWrap" class="qr-box"></div>
      <div class="qr-actions">
        <button id="copyConfBtn" class="omega-btn omega-btn--ghost" type="button">📋 <span data-en="Copy .conf" data-es="Copiar .conf">Copy .conf</span></button>
        <button id="dlConfBtn" class="omega-btn" type="button">⬇️ <span data-en="Download .conf" data-es="Descargar .conf">Download .conf</span></button>
      </div>
      <pre id="qrConf" class="conf-box"></pre>
    </section>

    <div id="peersGrid" class="omega-grid"></div>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
const NET_ERR = lang === "es" ? "Error de red" : "Network error";
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Gestor WireGuard" : "WireGuard Manager");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));
const closeQrBtn = document.getElementById("closeQrBtn");
closeQrBtn.setAttribute("aria-label", lang === "es" ? "Cerrar QR" : "Close QR");
closeQrBtn.title = lang === "es" ? "Cerrar QR" : "Close QR";

function esc(s){{return String(s||"").replace(/[&<>"']/g,m=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[m]));}}

function fmtBytes(n) {{
  let v = Number(n || 0);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {{ v /= 1024; u += 1; }}
  return v.toFixed(u === 0 ? 0 : 1) + " " + units[u];
}}

function syncBadge(st) {{
  const map = {{
    profile_only: ["omega-badge--muted", lang==="es" ? "Solo perfil local" : "Local profile only"],
    applied: ["omega-badge--green", lang==="es" ? "Aplicado en wg" : "Applied on wg"],
    pending_apply: ["omega-badge--amber", lang==="es" ? "Pendiente aplicar" : "Pending apply"],
    apply_failed: ["omega-badge--red", lang==="es" ? "Error al aplicar" : "Apply failed"],
    pending_revoke: ["omega-badge--amber", lang==="es" ? "Revocación pendiente" : "Pending revoke"],
    revoke_failed: ["omega-badge--red", lang==="es" ? "Error al revocar" : "Revoke failed"]
  }};
  const pair = map[st] || ["omega-badge--muted", st];
  return `<span class="omega-badge ${{pair[0]}}">${{esc(pair[1])}}</span>`;
}}

let activeConfName = "";
let activeConfText = "";

function loadWg() {{
  OmegaUI.apiFetch("api/peers").then(res => {{
    if (!res.ok) {{
      OmegaUI.toast((res.data && res.data.error) || NET_ERR);
      return;
    }}
    const d = res.data;
    document.getElementById("cIface").value = d.settings.interface || "wg0";
    document.getElementById("cEp").value = d.settings.endpoint || "";
    document.getElementById("cPub").value = d.settings.server_public_key || "";
    document.getElementById("cSub").value = d.settings.subnet || "10.66.66.0/24";
    document.getElementById("cDns").value = d.settings.dns || "";
    document.getElementById("cApply").value = d.settings.apply_to_interface ? "true" : "false";

    const modeB = document.getElementById("wgModeBadge");
    const modeNote = document.getElementById("wgModeNote");
    if (d.settings.apply_to_interface) {{
      modeB.className = "omega-badge omega-badge--amber";
      modeB.textContent = lang==="es" ? "Modo: Interfaz local" : "Mode: Local interface";
      modeNote.textContent = lang==="es"
        ? "Aplica altas y bajas en la interfaz local configurada mediante wg set (requiere permisos)."
        : "Applies peer changes to the configured local interface via wg set (requires privileges).";
    }} else {{
      modeB.className = "omega-badge omega-badge--blue";
      modeB.textContent = lang==="es" ? "Modo: Solo perfiles" : "Mode: Profile-only";
      modeNote.textContent = lang==="es"
        ? "Modo seguro sin privilegios: genera claves, .conf y QR SVG en wireguard.json sin modificar interfaces del sistema."
        : "Safe unprivileged mode: generates keys, .conf and SVG QR in wireguard.json without touching kernel interfaces.";
    }}

    const badge = document.getElementById("wgLiveBadge");
    if (d.live_available) {{
      badge.className = "omega-badge omega-badge--green";
      badge.textContent = (lang==="es"?"wg en vivo":"wg live") + " (" + d.settings.interface + ")";
    }} else {{
      badge.className = "omega-badge omega-badge--muted";
      badge.textContent = lang==="es" ? "Interfaz wg: No disponible" : "wg interface: Not available";
    }}
    const grid = document.getElementById("peersGrid");
    const peers = d.peers || [];
    if (!peers.length) {{
      grid.innerHTML = `<div class="omega-card"><p style="color:var(--omega-text-muted)">${{lang==="es"?"No hay peers configurados todavía.":"No WireGuard peers configured yet."}}</p></div>`;
      return;
    }}
    const delAria = lang === "es" ? "Eliminar peer" : "Delete peer";
    grid.innerHTML = peers.map(p => {{
      const kind = p.is_guest
        ? `<span class="omega-badge omega-badge--amber">${{lang==="es"?"Invitado":"Guest"}}</span>`
        : `<span class="omega-badge omega-badge--blue">${{lang==="es"?"Permanente":"Permanent"}}</span>`;
      const exp = p.expires_at ? new Date(p.expires_at * 1000).toLocaleString() : "—";
      const errHtml = p.last_sync_error ? `<div style="color:#f87171;font-size:.76rem">${{esc(p.last_sync_error)}}</div>` : "";
      let liveHtml = "";
      if (p.live) {{
        const hs = p.live.latest_handshake > 0
          ? new Date(p.live.latest_handshake * 1000).toLocaleString()
          : (lang === "es" ? "Nunca" : "Never");
        const rx = fmtBytes(p.live.rx_bytes);
        const tx = fmtBytes(p.live.tx_bytes);
        liveHtml = `<div style="margin-top:4px;color:var(--omega-text)">${{lang==="es"?"Último handshake":"Latest handshake"}}: <strong>${{esc(hs)}}</strong> · RX ${{esc(rx)}} / TX ${{esc(tx)}}</div>`;
      }}
      return `<div class="omega-card">
        <div class="omega-card-header"><strong>🔑 ${{esc(p.name)}}</strong><span style="display:flex;gap:6px;flex-wrap:wrap">${{kind}}${{syncBadge(p.sync_state)}}</span></div>
        <div style="font-size:.8rem;color:var(--omega-text-muted)">
          <div>IP: <strong style="color:var(--omega-text)">${{esc(p.address)}}</strong></div>
          <div>PubKey: <code style="word-break:break-all">${{esc(p.public_key)}}</code></div>
          ${{p.is_guest ? `<div>${{lang==="es"?"Caduca":"Expires"}}: ${{esc(exp)}}</div>` : ""}}
          ${{liveHtml}}
          ${{errHtml}}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="omega-btn" style="flex:1" data-action="qr" data-name="${{esc(p.name)}}">📱 QR / .conf</button>
          <button type="button" class="omega-btn omega-btn--red" data-action="delete" data-name="${{esc(p.name)}}" aria-label="${{esc(delAria + ' ' + p.name)}}" title="${{esc(delAria)}}">🗑️</button>
        </div>
      </div>`;
    }}).join("");
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function saveSettings(ev) {{
  ev.preventDefault();
  OmegaUI.apiFetch("api/settings", {{
    method: "POST",
    body: JSON.stringify({{
      interface: document.getElementById("cIface").value.trim(),
      endpoint: document.getElementById("cEp").value.trim(),
      server_public_key: document.getElementById("cPub").value.trim(),
      subnet: document.getElementById("cSub").value.trim(),
      dns: document.getElementById("cDns").value.trim(),
      apply_to_interface: document.getElementById("cApply").value === "true"
    }})
  }}).then(r => {{
    OmegaUI.toast(r.ok ? (lang==="es"?"Ajustes guardados":"Settings saved") : ((r.data && r.data.error) || "Error"));
    loadWg();
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function addPeer(ev) {{
  ev.preventDefault();
  const name = document.getElementById("pName").value.trim();
  const is_guest = document.getElementById("pType").value === "guest";
  const ttl_hours = Number(document.getElementById("pTtl").value || 24);
  OmegaUI.apiFetch("api/peers", {{method: "POST", body: JSON.stringify({{name, is_guest, ttl_hours}})}}).then(r => {{
    if (r.ok) {{
      document.getElementById("pName").value = "";
      OmegaUI.toast(r.data.notice || (lang==="es"?"Perfil generado":"Profile created"));
      loadWg();
      showQr(name);
    }} else {{
      OmegaUI.toast((r.data && r.data.error) || "Error");
    }}
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function showQr(name) {{
  OmegaUI.apiFetch("api/peers/" + encodeURIComponent(name) + "/config").then(r => {{
    if (!r.ok) {{
      OmegaUI.toast((r.data && r.data.error) || (lang==="es"?"No se pudo generar el QR":"Failed to load QR"));
      return;
    }}
    activeConfName = name;
    activeConfText = r.data.conf || "";
    document.getElementById("qrTitle").textContent = "🔐 " + name + ".conf";
    document.getElementById("qrSvgWrap").innerHTML = r.data.qr_svg;
    document.getElementById("qrConf").textContent = activeConfText;
    const card = document.getElementById("qrCard");
    card.hidden = false;
    card.scrollIntoView({{behavior: "smooth", block: "nearest"}});
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function copyConf() {{
  if (!activeConfText) return;
  const doneMsg = lang === "es" ? "Configuración .conf copiada" : ".conf copied to clipboard";
  const failMsg = lang === "es" ? "No se pudo copiar al portapapeles" : "Clipboard copy failed";
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(activeConfText)
      .then(() => OmegaUI.toast(doneMsg))
      .catch(() => OmegaUI.toast(failMsg));
    return;
  }}
  try {{
    const ta = document.createElement("textarea");
    ta.value = activeConfText;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    OmegaUI.toast(doneMsg);
  }} catch (_) {{
    OmegaUI.toast(failMsg);
  }}
}}

function downloadConf() {{
  if (!activeConfText || !activeConfName) return;
  const blob = new Blob([activeConfText], {{type: "text/plain;charset=utf-8"}});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = activeConfName + ".conf";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}}

function delPeer(name) {{
  const promptMsg = lang === "es"
    ? `¿Revocar y eliminar el peer "${{name}}"?`
    : `Revoke and delete peer "${{name}}"?`;
  if (!window.confirm(promptMsg)) return;
  OmegaUI.apiFetch("api/peers/" + encodeURIComponent(name), {{method: "DELETE"}}).then(r => {{
    OmegaUI.toast((r.data && (r.data.message || r.data.error)) || (lang === "es" ? "Completado" : "Done"));
    if (r.ok && activeConfName === name) {{
      document.getElementById("qrCard").hidden = true;
      activeConfName = "";
      activeConfText = "";
    }}
    loadWg();
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function sweepGuests() {{
  OmegaUI.apiFetch("api/sweep", {{method: "POST", body: "{{}}"}}).then(r => {{
    if (r.ok) {{
      OmegaUI.toast(r.data.notice || ("Removed: " + (r.data.removed || []).length));
      loadWg();
    }} else {{
      OmegaUI.toast((r.data && r.data.error) || "Error");
    }}
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function reconcileWg() {{
  OmegaUI.apiFetch("api/reconcile", {{method: "POST", body: "{{}}"}}).then(r => {{
    OmegaUI.toast((r.data && (r.data.notice || r.data.error)) || "Done");
    loadWg();
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

document.getElementById("cfgForm").addEventListener("submit", saveSettings);
document.getElementById("peerForm").addEventListener("submit", addPeer);
document.getElementById("reconcileBtn").addEventListener("click", reconcileWg);
document.getElementById("sweepBtn").addEventListener("click", sweepGuests);
closeQrBtn.addEventListener("click", () => {{ document.getElementById("qrCard").hidden = true; }});
document.getElementById("copyConfBtn").addEventListener("click", copyConf);
document.getElementById("dlConfBtn").addEventListener("click", downloadConf);
document.getElementById("peersGrid").addEventListener("click", ev => {{
  const btn = ev.target.closest("button[data-action]");
  if (!btn) return;
  const name = btn.dataset.name || "";
  if (btn.dataset.action === "qr") showQr(name);
  else if (btn.dataset.action === "delete") delPeer(name);
}});

loadWg();
</script>
</body>
</html>"""


class WireGuardHandler(OmegaRequestHandler):
    startup_has_root: bool | None = None

    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def _has_root(self) -> bool:
        cached = getattr(self.server, "omega_has_root", None)
        if cached is None:
            if self.startup_has_root is not None:
                cached = self.startup_has_root
            else:
                cached = bool(detect_capabilities(check_root=True).has_root)
            self.server.omega_has_root = cached  # type: ignore[attr-defined]
        return bool(cached)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if serve_shared_asset(self, path):
            return
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        if path in ("/", "/index.html"):
            send_panel_html(self, _render_html(cfg))
            return
        if path == "/api/peers":
            store = load_wg_store(paths)
            live = read_live_wg_telemetry(store.get("interface", "wg0"))
            self.send_json(200, {
                "mode": "local_interface" if store["apply_to_interface"] else "profile_only",
                "live_available": live["available"],
                "live_source": live["source"],
                "live_error": live.get("error", ""),
                "has_root": self._has_root(),
                "settings": {
                    "interface": store["interface"],
                    "apply_to_interface": store["apply_to_interface"],
                    "endpoint": store["endpoint"],
                    "server_public_key": store["server_public_key"],
                    "subnet": store["subnet"],
                    "dns": store["dns"],
                },
                "peers": [_public_peer_view(peer, live["peers"]) for peer in store["peers"]],
            })
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "peers" and parts[3] == "config":
            store = load_wg_store(paths)
            peer = next((x for x in store["peers"] if x["name"] == parts[2]), None)
            if peer is None:
                self.send_json(404, {"error": "Peer not found."})
                return
            conf = render_client_conf(peer, store)
            try:
                qr_svg = make_qr_svg(conf)
            except ValueError as exc:
                self.send_json(400, {"error": f"QR code generation failed: {exc}"})
                return
            self.send_json(200, {"name": peer["name"], "sync_state": peer["sync_state"], "conf": conf, "qr_svg": qr_svg})
            return
        self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, expected_hub_origin(cfg)):
            self.send_json(403, {"error": "Origin mismatch."})
            return

        if path == "/api/settings":
            body, status, err = self.read_json_body(max_bytes=4096)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                updated = update_wg_settings(body, paths)
            except (ValueError, TypeError) as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.send_json(200, {"ok": True, "settings": {k: updated[k] for k in ("interface", "apply_to_interface", "endpoint", "server_public_key", "subnet", "dns")}})
            return

        if path == "/api/peers":
            body, status, err = self.read_json_body(max_bytes=4096)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                peer = create_peer(
                    str(body.get("name") or ""),
                    is_guest=bool(body.get("is_guest", False)),
                    ttl_hours=body.get("ttl_hours"),
                    paths=paths,
                )
            except (ValueError, TypeError, RuntimeError) as exc:
                self.send_json(400, {"error": str(exc)})
                return
            notice = (
                "Profile generated locally (not applied to kernel interface)."
                if peer["sync_state"] == "profile_only"
                else ("Peer applied to interface." if peer["sync_state"] == "applied" else f"Profile saved, interface sync pending/failed: {peer['last_sync_error']}")
            )
            self.send_json(200, {"ok": True, "notice": notice, "peer": _public_peer_view(peer, {})})
            return

        if path == "/api/sweep":
            res = sweep_expired_guests(paths)
            self.send_json(200, {"ok": not bool(res.get("failed_revocations")), **res})
            return

        if path == "/api/reconcile":
            res = reconcile_interface(paths)
            self.send_json(200 if res["ok"] else 500, res)
            return

        self.send_json(404, {"error": "Not found."})

    def do_DELETE(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, expected_hub_origin(cfg)):
            self.send_json(403, {"error": "Origin mismatch."})
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "peers":
            ok, msg = delete_peer(parts[2], paths)
            status = 200 if ok else (404 if msg == "Peer not found." else 500)
            self.send_json(status, {"ok": ok, "message": msg})
            return
        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    WireGuardHandler.startup_has_root = bool(detect_capabilities(check_root=True).has_root)
    run_loopback_server(WireGuardHandler, module_id="wireguard", default_port=8086, port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
