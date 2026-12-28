"""Local, read-only status page.

Security model, in order of importance:

* It listens on the loopback interface only. The config loader refuses any
  other address, so the page is never reachable from the network. To view it
  from another machine, use an SSH tunnel.
* It is read-only: GET and HEAD only, and no request can change anything.
  With nothing to change there is nothing for a forged request to abuse.
* The Host header must name this machine, which blocks DNS-rebinding attacks
  (a web page elsewhere pointing its own domain at 127.0.0.1 to read the data).
* URLs are matched against a fixed table. No request path is ever turned into
  a file path, so there is no path traversal.
* A strict Content-Security-Policy allows only the page's own script and
  style. No third-party resources are loaded.
* The status data is built field by field from non-secret values; credentials
  are never part of it.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

from .config import StatusPageConfig

log = logging.getLogger(__name__)

_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}

SECURITY_HEADERS = (
    ("Content-Security-Policy",
     "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
     "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), geolocation=(), microphone=()"),
)

MAX_CONNECTIONS = 32


def _load_assets() -> Dict[str, bytes]:
    assets: Dict[str, bytes] = {}
    root = resources.files(__package__).joinpath("web")
    for name in {name for name, _ in _STATIC.values()}:
        assets[name] = root.joinpath(name).read_bytes()
    return assets


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, address: Tuple[str, int], handler: Any, family: int) -> None:
        self.address_family = family
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        # Cap concurrent connections so a local process cannot exhaust threads.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("Status page: connection error", exc_info=True)


class StatusServer:
    def __init__(self, config: StatusPageConfig, get_status: Callable[[], Dict[str, Any]]) -> None:
        self.config = config
        self.get_status = get_status
        self._assets = _load_assets()
        self._server: Optional[_Server] = None
        self._thread: Optional[threading.Thread] = None
        self.port = config.port

    def start(self) -> int:
        family = socket.AF_INET6 if ":" in self.config.bind else socket.AF_INET
        handler = self._make_handler()
        self._server = _Server((self.config.bind, self.config.port), handler, family)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, name="status-page", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    @property
    def url(self) -> str:
        host = "[%s]" % self.config.bind if ":" in self.config.bind else self.config.bind
        return "http://%s:%d/" % (host, self.port)

    def _allowed_hosts(self) -> Tuple[str, ...]:
        port = self.port
        names = ("127.0.0.1", "localhost", "[::1]")
        return tuple("%s:%d" % (name, port) for name in names) + (names if port == 80 else ())

    def _make_handler(self) -> Any:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "beldex-watchdog"
            sys_version = ""
            protocol_version = "HTTP/1.1"
            timeout = 15  # seconds a client may take to send its request

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - signature set by the base class
                log.debug("Status page: " + format, *args)

            def _send(self, status: int, content_type: str, body: bytes, cache: str = "no-store", head_only: bool = False,
                      extra: Tuple[Tuple[str, str], ...] = ()) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", cache)
                for name, value in SECURITY_HEADERS + extra:
                    self.send_header(name, value)
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)

            def _plain(self, status: int, text: str, head_only: bool = False, extra: Tuple[Tuple[str, str], ...] = ()) -> None:
                self._send(status, "text/plain; charset=utf-8", (text + "\n").encode("utf-8"), head_only=head_only, extra=extra)

            def _handle(self, head_only: bool) -> None:
                host = (self.headers.get("Host") or "").strip().lower()
                if host not in owner._allowed_hosts():
                    self._plain(403, "Forbidden: this page only answers requests addressed to this machine.", head_only)
                    return
                path = urlsplit(self.path).path
                if path == "/api/status":
                    try:
                        body = json.dumps(owner.get_status(), separators=(",", ":")).encode("utf-8")
                    except Exception:
                        log.exception("Status page: could not build the status")
                        self._plain(500, "Internal error.", head_only)
                        return
                    self._send(200, "application/json; charset=utf-8", body, head_only=head_only)
                elif path == "/healthz":
                    overall = "unknown"
                    try:
                        overall = str(owner.get_status().get("overall", "unknown"))
                    except Exception:
                        log.exception("Status page: could not build the status")
                    self._plain(200 if overall in ("healthy", "paused") else 503, overall, head_only)
                elif path in _STATIC:
                    name, content_type = _STATIC[path]
                    self._send(200, content_type, owner._assets[name], cache="no-cache", head_only=head_only)
                else:
                    self._plain(404, "Not found.", head_only)

            def do_GET(self) -> None:  # noqa: N802 - name set by the base class
                self._handle(head_only=False)

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle(head_only=True)

            def _refuse(self) -> None:
                self.close_connection = True
                self._plain(405, "This page is read-only.", extra=(("Allow", "GET, HEAD"),))

            do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _refuse  # noqa: N815

        return Handler
