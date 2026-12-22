"""Connection Speed Test module (M3): private LAN/VPN latency, download & upload diagnostics."""

from __future__ import annotations

import html
import socket
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from omega_server.core.auth import expected_hub_origin, hub_origin_ok
from omega_server.core.config import (
    OmegaPaths,
    atomic_write_json,
    load_config,
    load_json_safe,
    resolve_paths,
)
from omega_server.core.i18n import normalize_lang
from omega_server.core.network import detect_default_gateway, is_private_lan_ip
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import enforce_hub_auth, run_loopback_server, serve_shared_asset

MAX_PAYLOAD_BYTES = 16 * 1024 * 1024  # 16 MiB cap for low-RAM devices
DEFAULT_PAYLOAD_BYTES = 2 * 1024 * 1024
MAX_HISTORY_ENTRIES = 100
_CHUNK_64K = b"\x5a" * 65536


def history_file(paths: OmegaPaths) -> Path:
    return paths.data_dir / "speedtest_history.json"


def load_history(paths: OmegaPaths | None = None) -> list[dict[str, Any]]:
    p = paths or resolve_paths()
    raw = load_json_safe(history_file(p), default=[])
    return raw if isinstance(raw, list) else []


def append_history(entry: dict[str, Any], paths: OmegaPaths | None = None) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    rec = {
        "timestamp": int(entry.get("timestamp") or time.time()),
        "mode": str(entry.get("mode") or "lan_https")[:32],
        "ping_ms": round(float(entry["ping_ms"]), 2) if entry.get("ping_ms") is not None else None,
        "jitter_ms": round(float(entry["jitter_ms"]), 2) if entry.get("jitter_ms") is not None else None,
        "download_mbps": round(float(entry["download_mbps"]), 2) if entry.get("download_mbps") is not None else None,
        "upload_mbps": round(float(entry["upload_mbps"]), 2) if entry.get("upload_mbps") is not None else None,
    }
    items = load_history(p)
    items.append(rec)
    items = items[-MAX_HISTORY_ENTRIES:]
    atomic_write_json(history_file(p), items, mode=0o600)
    return rec


def measure_gateway_latency(cfg: dict[str, Any]) -> dict[str, Any]:
    """Measure TCP handshake RTT to configured private LAN gateway (non-root, offline-safe)."""
    gw = str((cfg.get("network") or {}).get("gateway") or "").strip()
    if not gw:
        gw, _ = detect_default_gateway()
    if not gw or not is_private_lan_ip(gw):
        return {"available": False, "gateway": None, "rtt_ms": None}

    samples: list[float] = []
    for _ in range(2):
        t0 = time.monotonic()
        try:
            with socket.create_connection((gw, 80), timeout=0.35):
                samples.append((time.monotonic() - t0) * 1000.0)
        except ConnectionRefusedError:
            samples.append((time.monotonic() - t0) * 1000.0)
        except OSError:
            break
    if not samples:
        return {"available": False, "gateway": gw, "rtt_ms": None}
    return {
        "available": True,
        "gateway": gw,
        "rtt_ms": round(sum(samples) / len(samples), 2),
        "samples": len(samples),
    }


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name = html.escape(str(cfg.get("server_name") or "Omega Server"))
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{server_name} · Connection Speed Test</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .metric-big{{font-size:clamp(1.6rem,4vw,2.2rem);font-weight:700;color:var(--omega-text)}}
  .metric-unit{{font-size:.82rem;color:var(--omega-text-muted);font-weight:500}}
  .chart-wrap{{width:100%;overflow-x:auto;padding-top:6px}}
  .hist-table{{width:100%;border-collapse:collapse;font-size:.82rem}}
  .hist-table th,.hist-table td{{text-align:left;padding:8px 6px;border-bottom:1px solid var(--omega-border)}}
  .hist-table th{{color:var(--omega-text-muted);font-weight:600}}
</style>
</head>
<body>
<div class="omega-container">
  <div class="omega-topbar">
    <a class="omega-back" href="/">← <span data-en="Back to Hub" data-es="Volver al Hub">Back to Hub</span></a>
    <div class="omega-lang-switch">
      <button id="lang-en" type="button" onclick="OmegaUI.setLang('en')">EN</button>
      <button id="lang-es" type="button" onclick="OmegaUI.setLang('es')">ES</button>
    </div>
  </div>
  <header class="omega-header">
    <div>
      <h1>📶 <span data-en="Connection Speed Test" data-es="Test de Conexión">Connection Speed Test</span></h1>
      <p data-en="Private LAN/VPN latency, jitter, download & upload test (100% offline-capable, zero external CDNs)" data-es="Diagnóstico privado de latencia, jitter, bajada y subida LAN/VPN (funciona sin Internet, sin CDNs externos)"></p>
    </div>
    <button id="runBtn" class="omega-btn" type="button" onclick="runTest()">▶ <span data-en="Start Test" data-es="Iniciar test">Start Test</span></button>
  </header>

  <div class="omega-grid" style="grid-template-columns:repeat(auto-fit,minmax(200px,1fr))">
    <div class="omega-card"><div class="omega-card-header"><strong data-en="Latency (Ping)" data-es="Latencia (Ping)">Latency</strong></div><div class="metric-big"><span id="mPing">—</span> <span class="metric-unit">ms</span></div></div>
    <div class="omega-card"><div class="omega-card-header"><strong>Jitter</strong></div><div class="metric-big"><span id="mJitter">—</span> <span class="metric-unit">ms</span></div></div>
    <div class="omega-card"><div class="omega-card-header"><strong data-en="Download" data-es="Bajada">Download</strong></div><div class="metric-big"><span id="mDown">—</span> <span class="metric-unit">Mbps</span></div></div>
    <div class="omega-card"><div class="omega-card-header"><strong data-en="Upload" data-es="Subida">Upload</strong></div><div class="metric-big"><span id="mUp">—</span> <span class="metric-unit">Mbps</span></div></div>
  </div>

  <section class="omega-card">
    <div class="omega-card-header">
      <strong data-en="Recent History (Local SVG)" data-es="Historial reciente (SVG local)">Recent History</strong>
      <span id="gwBadge" class="omega-badge omega-badge--muted">Gateway: —</span>
    </div>
    <div id="chartBox" class="chart-wrap"></div>
    <div style="overflow-x:auto">
      <table class="hist-table">
        <thead><tr>
          <th data-en="Time" data-es="Hora">Time</th>
          <th>Ping</th>
          <th>Jitter</th>
          <th data-en="Download" data-es="Bajada">Download</th>
          <th data-en="Upload" data-es="Subida">Upload</th>
        </tr></thead>
        <tbody id="histBody"></tbody>
      </table>
    </div>
  </section>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
document.getElementById("lang-" + lang).classList.add("active");
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));

function renderSparkline(items) {{
  const box = document.getElementById("chartBox");
  const recent = items.slice(-20);
  if (recent.length < 2) {{
    box.innerHTML = `<p style="font-size:.82rem;color:var(--omega-text-muted)">${{lang==="es"?"Ejecuta al menos 2 pruebas para dibujar el gráfico local.":"Run at least 2 tests to render the local chart."}}</p>`;
    return;
  }}
  const w = 640, h = 110, pad = 12;
  const maxVal = Math.max(10, ...recent.map(r => Math.max(r.download_mbps || 0, r.upload_mbps || 0)));
  const pts = (key) => recent.map((r, i) => {{
    const x = pad + (i / (recent.length - 1)) * (w - pad * 2);
    const y = h - pad - ((r[key] || 0) / maxVal) * (h - pad * 2);
    return `${{x.toFixed(1)}},${{y.toFixed(1)}}`;
  }}).join(" ");
  box.innerHTML = `<svg viewBox="0 0 ${{w}} ${{h}}" style="width:100%;max-height:130px;background:rgba(0,0,0,.22);border-radius:10px">
    <polyline fill="none" stroke="#3b82f6" stroke-width="2.5" points="${{pts('download_mbps')}}" />
    <polyline fill="none" stroke="#10b981" stroke-width="2.5" points="${{pts('upload_mbps')}}" />
  </svg>`;
}}

function loadHistory() {{
  OmegaUI.apiFetch("api/history").then(res => {{
    if (!res.ok) return;
    const items = res.data.history || [];
    const gw = res.data.gateway || {{}};
    const na = lang === "es" ? "No disponible" : "Not available";
    document.getElementById("gwBadge").textContent = "Gateway: " + (gw.available ? `${{gw.gateway}} (${{gw.rtt_ms}} ms)` : na);
    renderSparkline(items);
    const tb = document.getElementById("histBody");
    tb.innerHTML = items.slice(-10).reverse().map(r => {{
      const dt = new Date((r.timestamp || 0) * 1000).toLocaleTimeString();
      return `<tr><td>${{dt}}</td><td>${{r.ping_ms ?? "—"}} ms</td><td>${{r.jitter_ms ?? "—"}} ms</td><td>${{r.download_mbps ?? "—"}} Mbps</td><td>${{r.upload_mbps ?? "—"}} Mbps</td></tr>`;
    }}).join("");
  }});
}}

async function runTest() {{
  const btn = document.getElementById("runBtn");
  btn.disabled = true;
  try {{
    // 1. Ping & Jitter (5 samples)
    const rtts = [];
    for (let i = 0; i < 5; i++) {{
      const t0 = performance.now();
      await fetch("api/ping?n=" + i, {{credentials: "same-origin", cache: "no-store"}});
      rtts.push(performance.now() - t0);
    }}
    const pingMs = rtts.reduce((a, b) => a + b, 0) / rtts.length;
    const jitterMs = rtts.slice(1).reduce((a, b, idx) => a + Math.abs(b - rtts[idx]), 0) / Math.max(1, rtts.length - 1);
    document.getElementById("mPing").textContent = pingMs.toFixed(1);
    document.getElementById("mJitter").textContent = jitterMs.toFixed(1);

    // 2. Download test (2 MiB from Omega Server over same HTTPS Hub)
    const dlBytes = 2 * 1024 * 1024;
    const tD0 = performance.now();
    const dlResp = await fetch("api/payload?bytes=" + dlBytes, {{credentials: "same-origin", cache: "no-store"}});
    const dlBuf = await dlResp.arrayBuffer();
    const dlSec = Math.max(0.001, (performance.now() - tD0) / 1000);
    const dlMbps = (dlBuf.byteLength * 8) / (dlSec * 1e6);
    document.getElementById("mDown").textContent = dlMbps.toFixed(1);

    // 3. Upload test (1 MiB to Omega Server)
    const upBuf = new Uint8Array(1024 * 1024);
    const tU0 = performance.now();
    const upResp = await fetch("api/upload", {{method: "POST", credentials: "same-origin", body: upBuf}});
    const upSec = Math.max(0.001, (performance.now() - tU0) / 1000);
    const upMbps = upResp.ok ? (upBuf.byteLength * 8) / (upSec * 1e6) : 0;
    document.getElementById("mUp").textContent = upMbps.toFixed(1);

    await OmegaUI.apiFetch("api/history", {{
      method: "POST",
      body: JSON.stringify({{mode: "lan_https", ping_ms: pingMs, jitter_ms: jitterMs, download_mbps: dlMbps, upload_mbps: upMbps}})
    }});
    OmegaUI.toast(lang === "es" ? "Prueba completada" : "Test finished");
    loadHistory();
  }} catch (_) {{
    OmegaUI.toast(lang === "es" ? "Error durante la prueba" : "Speed test failed");
  }} finally {{
    btn.disabled = false;
  }}
}}

loadHistory();
</script>
</body>
</html>"""


class SpeedtestHandler(OmegaRequestHandler):
    max_body_bytes = MAX_PAYLOAD_BYTES

    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if serve_shared_asset(self, path):
            return
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        if path in ("/", "/index.html"):
            self.send_html(200, _render_html(cfg))
            return
        if path == "/api/ping":
            self.send_json(200, {"pong": True, "ts": time.time()})
            return
        if path == "/api/payload":
            qs = parse_qs(parsed.query)
            raw_b = (qs.get("bytes") or [str(DEFAULT_PAYLOAD_BYTES)])[0]
            try:
                size = max(1024, min(MAX_PAYLOAD_BYTES, int(raw_b)))
            except ValueError:
                size = DEFAULT_PAYLOAD_BYTES
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            rem = size
            while rem > 0:
                chunk = _CHUNK_64K if rem >= len(_CHUNK_64K) else _CHUNK_64K[:rem]
                self.wfile.write(chunk)
                rem -= len(chunk)
            return
        if path == "/api/history":
            self.send_json(200, {"history": load_history(paths), "gateway": measure_gateway_latency(cfg)})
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
        if path == "/api/upload":
            raw_len = self.headers.get("Content-Length", "0").strip()
            if not raw_len.isdigit():
                self.send_json(400, {"error": "Invalid Content-Length."})
                return
            length = int(raw_len)
            if length > MAX_PAYLOAD_BYTES:
                self.send_json(413, {"error": "Upload payload exceeds 16 MiB cap."})
                return
            t0 = time.monotonic()
            rem = length
            while rem > 0:
                buf = self.rfile.read(min(65536, rem))
                if not buf:
                    break
                rem -= len(buf)
            elapsed = max(0.0005, time.monotonic() - t0)
            received = length - rem
            mbps = round((received * 8) / (elapsed * 1e6), 2)
            self.send_json(200, {"ok": True, "bytes": received, "seconds": round(elapsed, 4), "mbps": mbps})
            return
        if path == "/api/history":
            body, status, err = self.read_json_body(max_bytes=4096)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                rec = append_history(body, paths)
            except (TypeError, ValueError) as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.send_json(200, {"ok": True, "record": rec})
            return
        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    run_loopback_server(SpeedtestHandler, module_id="speedtest", default_port=8099, port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
