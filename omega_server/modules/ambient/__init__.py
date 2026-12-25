"""Ambient Audio Player (M4): local browser streaming + optional server-speaker playback with sleep timer."""

from __future__ import annotations

import html
import json
import mimetypes
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from omega_server.core.auth import expected_hub_origin, hub_origin_ok
from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)

ALLOWED_EXTS = frozenset({".mp3", ".ogg", ".wav", ".flac", ".m4a", ".opus"})
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")
STREAM_CHUNK_BYTES = 65536


def parse_byte_range(range_header: str | None, total_size: int) -> tuple[int, int] | None | str:
    """Parse RFC 7233 single byte range (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).

    Returns:
      - None when no Range header is supplied (serve full 200 stream).
      - (start, end) inclusive byte range for 206 Partial Content.
      - "unsatisfiable" for invalid/out-of-bounds ranges (416 Range Not Satisfiable).
    """
    if not range_header:
        return None
    raw = range_header.strip()
    if not raw.lower().startswith("bytes="):
        return "unsatisfiable"
    spec = raw[6:].strip()
    if "," in spec or "-" not in spec or total_size <= 0:
        return "unsatisfiable"
    start_s, _, end_s = spec.partition("-")
    start_s, end_s = start_s.strip(), end_s.strip()
    try:
        if not start_s:
            suffix = int(end_s)
            if suffix <= 0:
                return "unsatisfiable"
            start = max(0, total_size - suffix)
            end = total_size - 1
        else:
            start = int(start_s)
            end = int(end_s) if end_s else (total_size - 1)
    except ValueError:
        return "unsatisfiable"
    if start < 0 or start >= total_size or end < start:
        return "unsatisfiable"
    end = min(end, total_size - 1)
    return start, end

_PLAYER_LOCK = threading.Lock()
_PLAYER_STATE: dict[str, Any] = {
    "proc": None,
    "backend": None,
    "termux_playing": False,
    "track": None,
    "volume": 70,
    "started_at": None,
    "stop_at": None,
    "timer": None,
}


def ambient_dir(paths: OmegaPaths) -> Path:
    return paths.data_dir / "ambient"


def detect_audio_backend() -> str | None:
    for tool in ("mpv", "ffplay", "termux-media-player"):
        if shutil.which(tool):
            return tool
    return None


def safe_track_path(filename: str, paths: OmegaPaths) -> Path | None:
    """Resolve a track filename inside ambient_dir strictly blocking path traversal."""
    clean = unquote(str(filename or "")).strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        return None
    if not SAFE_FILENAME_RE.fullmatch(clean):
        return None
    base = ambient_dir(paths).resolve()
    target = (base / clean).resolve()
    if target.parent != base or target.suffix.lower() not in ALLOWED_EXTS or not target.is_file():
        return None
    return target


def list_tracks(paths: OmegaPaths) -> list[dict[str, Any]]:
    base = ambient_dir(paths)
    if not base.is_dir():
        return []
    tracks: list[dict[str, Any]] = []
    for item in sorted(base.iterdir()):
        if item.is_file() and item.suffix.lower() in ALLOWED_EXTS and SAFE_FILENAME_RE.fullmatch(item.name):
            tracks.append({
                "name": item.name,
                "size_bytes": item.stat().st_size,
                "ext": item.suffix.lower(),
            })
    return tracks


def _stop_server_playback_locked() -> None:
    timer = _PLAYER_STATE.get("timer")
    if isinstance(timer, threading.Timer):
        timer.cancel()
    proc = _PLAYER_STATE.get("proc")
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if _PLAYER_STATE.get("backend") == "termux-media-player" or _PLAYER_STATE.get("termux_playing"):
        tmp_bin = shutil.which("termux-media-player")
        if tmp_bin:
            try:
                subprocess.run(
                    [tmp_bin, "stop"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
            except (OSError, subprocess.SubprocessError):
                pass
    _PLAYER_STATE.update({
        "proc": None,
        "backend": None,
        "termux_playing": False,
        "track": None,
        "started_at": None,
        "stop_at": None,
        "timer": None,
    })


def _playback_status_locked() -> dict[str, Any]:
    backend = detect_audio_backend()
    active_backend = _PLAYER_STATE.get("backend")
    if active_backend == "termux-media-player":
        playing = False
        tmp_bin = shutil.which("termux-media-player")
        if tmp_bin:
            try:
                info = subprocess.run(
                    [tmp_bin, "info"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                out_l = (info.stdout or "").lower()
                if info.returncode == 0 and "status: playing" in out_l:
                    playing = True
                elif info.returncode == 0 and ("no track" in out_l or "stopped" in out_l):
                    playing = False
                else:
                    playing = bool(_PLAYER_STATE.get("termux_playing"))
            except (OSError, subprocess.SubprocessError):
                playing = bool(_PLAYER_STATE.get("termux_playing"))
        if not playing:
            _PLAYER_STATE.update({
                "proc": None,
                "backend": None,
                "termux_playing": False,
                "track": None,
                "started_at": None,
                "stop_at": None,
            })
    else:
        proc = _PLAYER_STATE.get("proc")
        playing = proc is not None and proc.poll() is None
        if not playing and proc is not None:
            _PLAYER_STATE.update({
                "proc": None,
                "backend": None,
                "termux_playing": False,
                "track": None,
                "started_at": None,
                "stop_at": None,
            })
    return {
        "server_backend_available": backend is not None,
        "server_backend": backend,
        "playing": playing,
        "track": _PLAYER_STATE.get("track") if playing else None,
        "volume": _PLAYER_STATE.get("volume", 70),
        "stop_at": _PLAYER_STATE.get("stop_at") if playing else None,
    }


def stop_server_playback() -> dict[str, Any]:
    with _PLAYER_LOCK:
        _stop_server_playback_locked()
        return _playback_status_locked()


def start_server_playback(
    filename: str,
    *,
    paths: OmegaPaths,
    volume: int = 70,
    timer_minutes: int = 0,
) -> tuple[bool, str]:
    backend = detect_audio_backend()
    if not backend:
        return False, "No local audio backend (mpv / ffplay / termux-media-player) available on server."
    target = safe_track_path(filename, paths)
    if target is None:
        return False, "Invalid or missing audio track."
    vol = max(0, min(100, int(volume)))
    mins = max(0, min(480, int(timer_minutes)))

    with _PLAYER_LOCK:
        _stop_server_playback_locked()
        proc: subprocess.Popen | None = None
        termux_playing = False
        if backend == "termux-media-player":
            try:
                res = subprocess.run(
                    [backend, "play", str(target)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return False, str(exc)
            if res.returncode != 0:
                return False, (res.stderr or res.stdout or f"termux-media-player exited {res.returncode}").strip()
            termux_playing = True
        else:
            if backend == "mpv":
                cmd = [backend, "--no-video", "--loop=inf", f"--volume={vol}", str(target)]
            else:
                cmd = [backend, "-nodisp", "-loop", "0", "-volume", str(vol), "-loglevel", "quiet", str(target)]
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError as exc:
                return False, str(exc)

        now = time.time()
        stop_at = now + mins * 60 if mins > 0 else None
        timer_obj = None
        if mins > 0:
            timer_obj = threading.Timer(mins * 60, stop_server_playback)
            timer_obj.daemon = True
            timer_obj.start()
        _PLAYER_STATE.update({
            "proc": proc,
            "backend": backend,
            "termux_playing": termux_playing,
            "track": target.name,
            "volume": vol,
            "started_at": int(now),
            "stop_at": int(stop_at) if stop_at else None,
            "timer": timer_obj,
        })
    return True, f"Playing '{target.name}' on server via {backend}."


def playback_status() -> dict[str, Any]:
    with _PLAYER_LOCK:
        return _playback_status_locked()


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "Ambient Audio Player", "Audio Ambiental")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .trk-row{{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;padding:12px;border:1px solid var(--omega-border);border-radius:10px;background:rgba(255,255,255,.015)}}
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
      <h1>🌧️ <span data-en="Ambient Audio Player" data-es="Audio Ambiental">Ambient Audio Player</span></h1>
      <p data-en="Play local ambient tracks in your browser or on the server speaker with an optional sleep timer" data-es="Reproduce pistas ambientales locales en tu navegador o en el altavoz del servidor con temporizador"></p>
    </div>
    <span id="srvAudioBadge" class="omega-badge omega-badge--muted">...</span>
  </header>

  <main class="omega-main">
    <section class="omega-card">
      <div class="omega-card-header">
        <strong data-en="Browser Player" data-es="Reproductor en navegador">Browser Player</strong>
        <span id="timerCountdown" class="omega-badge omega-badge--blue" hidden aria-live="polite"></span>
      </div>
      <audio id="browserAudio" controls loop style="width:100%"></audio>
      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;font-size:.82rem;color:var(--omega-text-muted)">
        <label for="timerSel" data-en="Sleep timer (minutes):" data-es="Temporizador (minutos):">Sleep timer (minutes):</label>
        <select id="timerSel" class="omega-input" style="max-width:150px">
          <option value="0" data-en="Off" data-es="Desactivado">Off</option>
          <option value="15">15 min</option>
          <option value="30">30 min</option>
          <option value="60">60 min</option>
        </select>
        <button id="stopServerBtn" class="omega-btn omega-btn--red" type="button" disabled>⏹ <span data-en="Stop Server Audio" data-es="Parar audio servidor">Stop Server Audio</span></button>
      </div>
    </section>

    <section class="omega-card">
      <div class="omega-card-header"><strong data-en="Local Tracks" data-es="Pistas locales">Local Tracks</strong></div>
      <div id="tracksBox" style="display:flex;flex-direction:column;gap:10px"></div>
    </section>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
const NET_ERR = lang === "es" ? "Error de red" : "Network error";
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Audio Ambiental" : "Ambient Audio Player");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));
function esc(s){{return String(s||"").replace(/[&<>"']/g,m=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[m]));}}

const audioEl = document.getElementById("browserAudio");
const countdownEl = document.getElementById("timerCountdown");
const stopServerBtn = document.getElementById("stopServerBtn");
let browserTimer = null;
let countdownIv = null;
let browserStopAt = 0;

function clearBrowserTimer() {{
  if (browserTimer) {{ clearTimeout(browserTimer); browserTimer = null; }}
  if (countdownIv) {{ clearInterval(countdownIv); countdownIv = null; }}
  browserStopAt = 0;
  countdownEl.hidden = true;
  countdownEl.textContent = "";
}}

function updateCountdown() {{
  if (!browserStopAt) {{ clearBrowserTimer(); return; }}
  const remSec = Math.max(0, Math.ceil((browserStopAt - Date.now()) / 1000));
  if (remSec <= 0) {{
    audioEl.pause();
    clearBrowserTimer();
    OmegaUI.toast(lang === "es" ? "Temporizador finalizado" : "Sleep timer finished");
    return;
  }}
  const m = Math.floor(remSec / 60);
  const s = remSec % 60;
  const prefix = lang === "es" ? "Temporizador" : "Sleep timer";
  countdownEl.textContent = `⏱️ ${{prefix}}: ${{String(m).padStart(2, "0")}}:${{String(s).padStart(2, "0")}}`;
  countdownEl.hidden = false;
}}

audioEl.addEventListener("error", () => {{
  clearBrowserTimer();
  OmegaUI.toast(lang === "es" ? "No se pudo reproducir la pista en el navegador" : "Failed to play track in browser");
}});
audioEl.addEventListener("pause", () => {{
  if (audioEl.paused) clearBrowserTimer();
}});

function loadAmbient() {{
  OmegaUI.apiFetch("api/tracks").then(r => {{
    if (!r.ok) {{
      OmegaUI.toast((r.data && r.data.error) || NET_ERR);
      return;
    }}
    const d = r.data;
    const st = d.playback || {{}};
    const badge = document.getElementById("srvAudioBadge");
    if (st.server_backend_available) {{
      badge.className = st.playing ? "omega-badge omega-badge--green" : "omega-badge omega-badge--blue";
      badge.textContent = st.playing
        ? ((lang==="es"?"Reproduciendo":"Playing") + ": " + st.track)
        : ((lang==="es"?"Altavoz servidor":"Server speaker") + ": " + st.server_backend);
    }} else {{
      badge.className = "omega-badge omega-badge--muted";
      badge.textContent = lang==="es" ? "Altavoz servidor: No disponible" : "Server speaker: Not available";
    }}
    stopServerBtn.disabled = !(st.server_backend_available && st.playing);

    const box = document.getElementById("tracksBox");
    const tracks = d.tracks || [];
    if (!tracks.length) {{
      box.innerHTML = `<p style="color:var(--omega-text-muted)">${{lang==="es"?"Añade archivos .mp3/.ogg/.wav/.flac en <code>~/.local/share/omega-server/ambient/</code> para empezar.":"Add .mp3/.ogg/.wav/.flac files to <code>~/.local/share/omega-server/ambient/</code> to get started."}}</p>`;
      return;
    }}
    box.innerHTML = tracks.map(t => `<div class="trk-row">
      <div><strong>🎵 ${{esc(t.name)}}</strong> <small style="color:var(--omega-text-muted)">(${{(t.size_bytes/1024).toFixed(1)}} KB)</small></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button type="button" class="omega-btn" data-action="browser" data-track="${{esc(t.name)}}">▶ ${{lang==="es"?"Navegador":"Browser"}}</button>
        <button type="button" class="omega-btn omega-btn--green" data-action="server" data-track="${{esc(t.name)}}" ${{st.server_backend_available?"":"disabled"}}>🔊 ${{lang==="es"?"Servidor":"Server"}}</button>
      </div>
    </div>`).join("");
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function playBrowser(name) {{
  clearBrowserTimer();
  audioEl.src = "api/stream/" + encodeURIComponent(name);
  audioEl.play().catch(() => {{
    OmegaUI.toast(lang === "es" ? "El navegador bloqueó la reproducción automática" : "Browser blocked audio playback");
  }});
  const mins = Number(document.getElementById("timerSel").value || 0);
  if (mins > 0) {{
    browserStopAt = Date.now() + mins * 60000;
    updateCountdown();
    countdownIv = setInterval(updateCountdown, 1000);
    browserTimer = setTimeout(updateCountdown, mins * 60000 + 250);
  }}
}}

function playServer(name) {{
  const mins = Number(document.getElementById("timerSel").value || 0);
  OmegaUI.apiFetch("api/play", {{method: "POST", body: JSON.stringify({{track: name, timer_minutes: mins}})}})
    .then(r => {{
      OmegaUI.toast((r.data && (r.data.message || r.data.error)) || (r.ok ? "Playing" : "Error"));
      loadAmbient();
    }})
    .catch(() => OmegaUI.toast(NET_ERR));
}}

function stopServer() {{
  OmegaUI.apiFetch("api/stop", {{method: "POST", body: "{{}}"}})
    .then(r => {{
      if (r.ok) OmegaUI.toast(lang==="es"?"Audio detenido":"Audio stopped");
      else OmegaUI.toast((r.data && r.data.error) || "Error");
      loadAmbient();
    }})
    .catch(() => OmegaUI.toast(NET_ERR));
}}

stopServerBtn.addEventListener("click", stopServer);
document.getElementById("tracksBox").addEventListener("click", ev => {{
  const btn = ev.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  const track = btn.dataset.track || "";
  if (btn.dataset.action === "browser") playBrowser(track);
  else if (btn.dataset.action === "server") playServer(track);
}});

loadAmbient();
</script>
</body>
</html>"""


class AmbientHandler(OmegaRequestHandler):
    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def _stream_audio(self, target: Path, *, head_only: bool = False) -> None:
        total_size = target.stat().st_size
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        parsed_range = parse_byte_range(self.headers.get("Range"), total_size)

        if parsed_range == "unsatisfiable":
            self.send_response(416)
            self._send_security_headers()
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes */{total_size}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed_range is None:
            start, end = 0, max(0, total_size - 1)
            length = total_size
            self.send_response(200)
        else:
            start, end = parsed_range
            length = end - start + 1
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")

        self._send_security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "private, max-age=60")
        self.send_header("Content-Length", str(length))
        self.end_headers()
        if head_only or length == 0:
            return

        remaining = length
        try:
            with open(target, "rb") as fh:
                fh.seek(start)
                while remaining > 0:
                    chunk = fh.read(min(STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            # Client cancelled playback or seeked to a new offset — close cleanly
            pass

    def do_HEAD(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        if path.startswith("/api/stream/"):
            fname = path[len("/api/stream/") :]
            target = safe_track_path(fname, paths)
            if target is None:
                self.send_json(404, {"error": "Track not found."})
                return
            self._stream_audio(target, head_only=True)
            return
        self.send_json(404, {"error": "Not found."})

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
        if path == "/api/tracks":
            self.send_json(200, {"tracks": list_tracks(paths), "playback": playback_status()})
            return
        if path.startswith("/api/stream/"):
            fname = path[len("/api/stream/") :]
            target = safe_track_path(fname, paths)
            if target is None:
                self.send_json(404, {"error": "Track not found."})
                return
            self._stream_audio(target, head_only=False)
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
        if path == "/api/play":
            body, status, err = self.read_json_body(max_bytes=2048)
            if body is None:
                self.send_json(status, {"error": err})
                return
            raw_vol = body.get("volume", 70)
            raw_mins = body.get("timer_minutes", 0)
            if isinstance(raw_vol, bool) or isinstance(raw_mins, bool):
                self.send_json(400, {"error": "volume and timer_minutes must be integers."})
                return
            try:
                vol_int = int(raw_vol)
                mins_int = int(raw_mins)
            except (TypeError, ValueError):
                self.send_json(400, {"error": "volume and timer_minutes must be integers."})
                return
            ok, msg = start_server_playback(
                str(body.get("track") or ""),
                paths=paths,
                volume=vol_int,
                timer_minutes=mins_int,
            )
            self.send_json(200 if ok else 400, {"ok": ok, "message": msg, "playback": playback_status()})
            return
        if path == "/api/stop":
            st = stop_server_playback()
            self.send_json(200, {"ok": True, "playback": st})
            return
        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    try:
        run_loopback_server(AmbientHandler, module_id="ambient", default_port=8098, port_override=port)
    finally:
        stop_server_playback()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
