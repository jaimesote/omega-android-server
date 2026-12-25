"""Resilient HTTP server (ServidorOmega) and standard security response helpers."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class OmegaHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer hardened for Android/Termux Wi-Fi drops and bounded load.

    Prevents the 100% CPU accept4 spin-loop observed on Android when a listening
    socket dies on network change: uses non-blocking accept, exponential backoff,
    exits with code 7 after repeated failures so the supervisor relaunches cleanly,
    and caps concurrent request worker threads.
    """

    allow_reuse_address = True
    daemon_threads = True
    MAX_ACCEPT_FAILURES = int(os.getenv("OMEGA_ACCEPT_FAILURES", "30"))
    BACKOFF_MAX = float(os.getenv("OMEGA_ACCEPT_BACKOFF_MAX", "5.0"))
    REQUEST_TIMEOUT = float(os.getenv("OMEGA_REQUEST_TIMEOUT", "10.0"))
    MAX_HANDLERS = int(os.getenv("OMEGA_MAX_HANDLERS", "16"))

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._accept_failures = 0
        self._handler_slots = threading.BoundedSemaphore(self.MAX_HANDLERS)
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._handler_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._handler_slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._handler_slots.release()

    def server_bind(self) -> None:
        super().server_bind()
        try:
            self.socket.setblocking(False)
        except OSError:
            pass

    def get_request(self):
        try:
            req = super().get_request()
        except OSError as exc:
            self._accept_failures += 1
            if self._accept_failures == 1 or self._accept_failures % 10 == 0:
                print(
                    f"[omega-server] accept failed ({self._accept_failures} consecutive): {exc!r}",
                    file=sys.stderr,
                    flush=True,
                )
            time.sleep(min(self.BACKOFF_MAX, 0.1 * self._accept_failures))
            if self._accept_failures >= self.MAX_ACCEPT_FAILURES:
                print(
                    f"[omega-server] {self._accept_failures} consecutive accept failures; "
                    "exiting with code 7 for supervisor recovery.",
                    file=sys.stderr,
                    flush=True,
                )
                raise SystemExit(7)
            raise
        self._accept_failures = 0
        try:
            req[0].settimeout(self.REQUEST_TIMEOUT)
        except OSError:
            req[0].close()
            raise
        return req


class OmegaRequestHandler(BaseHTTPRequestHandler):
    """Base handler with standard security headers, JSON I/O, and clean logging."""

    max_body_bytes = 32 * 1024

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep logs compact to protect eMMC flash storage and prevent log injection
        cmd = str(getattr(self, "command", "") or "").replace("\r", "").replace("\n", "")
        path = str(getattr(self, "path", "") or "").replace("\r", "").replace("\n", "")
        try:
            msg = (format % args) if args else str(format)
        except Exception:
            msg = str(format)
        msg = msg.replace("\r", "").replace("\n", "")
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {cmd} {path} -> {msg}\n")

    def _send_security_headers(self, *, skip: set[str] | frozenset[str] = frozenset()) -> None:
        if "x-content-type-options" not in skip:
            self.send_header("X-Content-Type-Options", "nosniff")
        if "x-frame-options" not in skip:
            self.send_header("X-Frame-Options", "DENY")
        if "referrer-policy" not in skip:
            self.send_header("Referrer-Policy", "no-referrer")
        if "content-security-policy" not in skip:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; media-src 'self'; connect-src 'self'; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'none'",
            )

    def send_json(self, status: int, payload: Any, *, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        skip = {k.lower() for k in (extra_headers or {})}
        self.send_response(status)
        self._send_security_headers(skip=skip)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, status: int, html_text: str, *, extra_headers: dict[str, str] | None = None) -> None:
        body = html_text.encode("utf-8")
        skip = {k.lower() for k in (extra_headers or {})}
        self.send_response(status)
        self._send_security_headers(skip=skip)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, status: int, data: bytes, content_type: str, *, cache: str = "no-store") -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_redirect(self, location: str, status: int = 302) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_json_body(self, max_bytes: int | None = None) -> tuple[dict[str, Any] | None, int, str]:
        limit = self.max_body_bytes if max_bytes is None else max_bytes
        raw_len = self.headers.get("Content-Length", "0").strip()
        if not raw_len.isdigit():
            return None, 400, "Invalid Content-Length."
        length = int(raw_len)
        if length > limit:
            return None, 413, "Request body too large."
        if length == 0:
            return {}, 200, ""
        try:
            raw = self.rfile.read(length)
        except OSError:
            return None, 408, "Request timeout."
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None, 400, "Invalid JSON payload."
        if not isinstance(parsed, dict):
            return None, 400, "JSON body must be an object."
        return parsed, 200, ""
