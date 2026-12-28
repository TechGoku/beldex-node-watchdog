"""Shared test doubles: a controllable clock, scripted RPC replies and friends."""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence

from beldex_watchdog import rpc
from beldex_watchdog.alerts import Alert, Dispatcher
from beldex_watchdog.config import Config, load_config
from beldex_watchdog.process import NOT_RUNNING, RUNNING, UNKNOWN, ProcessInfo
from beldex_watchdog.rpc import RpcResult
from beldex_watchdog.util import Clock, CommandResult


class FakeClock(Clock):
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.wall = start
        self.mono = 1000.0

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


def info_reply(height: int = 6_000_000, **extra: Any) -> Dict[str, Any]:
    reply: Dict[str, Any] = {
        "status": "OK", "height": height, "target_height": 0, "nettype": "mainnet", "version": "7.0.4", "target": 30,
        "master_node": False, "start_time": 1_799_990_000, "free_space": 50 * 1024**3,
        "outgoing_connections_count": 8, "incoming_connections_count": 20,
    }
    reply.update(extra)
    return reply


def mn_reply(now: float, **extra: Any) -> Dict[str, Any]:
    state: Dict[str, Any] = {
        "master_node_pubkey": "ab" * 32, "public_ip": "203.0.113.5", "registration_height": 5_900_000, "funded": True,
        "active": True, "state_height": 5_900_000, "last_uptime_proof": int(now) - 600, "earned_downtime_blocks": 2000,
        "decommission_count": 0, "requested_unlock_height": 0, "total_contributed": 10**13, "staking_requirement": 10**13,
        "master_node_version": [7, 0, 4],
    }
    state.update(extra)
    return {"status": "OK", "height": 5_999_999, "master_node_state": state}


class ScriptedProber:
    """Returns whatever the test set last; counts the calls."""

    def __init__(self) -> None:
        self.info: RpcResult = RpcResult(rpc.OUTCOME_OK, 0.01, "done", "", info_reply())
        self.mn: RpcResult = RpcResult(rpc.OUTCOME_ERROR, 0.0, "rpc", "not scripted")
        self.info_calls = 0

    def ok(self, height: int = 6_000_000, **extra: Any) -> None:
        self.info = RpcResult(rpc.OUTCOME_OK, 0.012, "done", "", info_reply(height, **extra))

    def timeout(self) -> None:
        self.info = RpcResult(rpc.OUTCOME_TIMEOUT, 15.0, "response", "connected, but no reply within 15s")

    def refused(self) -> None:
        self.info = RpcResult(rpc.OUTCOME_REFUSED, 0.001, "connect", "connection refused")

    def error(self, message: str = "HTTP status 500") -> None:
        self.info = RpcResult(rpc.OUTCOME_ERROR, 0.01, "response", message)

    def master_node(self, reply: Dict[str, Any]) -> None:
        self.mn = RpcResult(rpc.OUTCOME_OK, 0.01, "done", "", reply)

    def get_info(self) -> RpcResult:
        self.info_calls += 1
        return self.info

    def get_master_node_status(self) -> RpcResult:
        return self.mn


class FakeInspector:
    def __init__(self) -> None:
        self.info = ProcessInfo(RUNNING, 4242, 86400.0, "active (running)")

    def running(self, age: float = 86400.0, pid: int = 4242) -> None:
        self.info = ProcessInfo(RUNNING, pid, age, "active (running)")

    def stopped(self, detail: str = "inactive (dead)") -> None:
        self.info = ProcessInfo(NOT_RUNNING, detail=detail)

    def unknown(self, detail: str = "systemctl failed") -> None:
        self.info = ProcessInfo(UNKNOWN, detail=detail)

    def inspect(self) -> ProcessInfo:
        return self.info


class FakeRunner:
    """Stands in for run_command; records every command it was asked to run."""

    def __init__(self, clock: Optional[FakeClock] = None) -> None:
        self.calls: List[List[str]] = []
        self.succeed = True
        self.duration = 95.0
        self.clock = clock
        self.on_run: Optional[Callable[[], None]] = None

    def __call__(self, argv: Sequence[str], timeout: float) -> CommandResult:
        self.calls.append(list(argv))
        if self.clock is not None:
            self.clock.advance(self.duration)
        if self.on_run is not None:
            self.on_run()
        if self.succeed:
            return CommandResult(list(argv), 0, "", "", self.duration)
        return CommandResult(list(argv), 1, "", "Job for beldex-node.service failed", self.duration)


class CollectingDispatcher(Dispatcher):
    """Keeps alerts in a list instead of sending them."""

    def __init__(self) -> None:
        super().__init__([], "test-host", max_per_hour=1000)
        self.alerts: List[Alert] = []

    def submit(self, alert: Alert) -> bool:
        self.alerts.append(alert)
        return True

    def titles(self) -> List[str]:
        return [alert.title for alert in self.alerts]

    def severities(self) -> List[str]:
        return [alert.severity for alert in self.alerts]


BASE_CONFIG = """\
[watchdog]
host_label = test-host
interval = 30s
state_dir = {state_dir}

[node:main]
rpc_url = http://127.0.0.1:19091
unit = beldex-node.service
{node}

[thresholds]
{thresholds}

[alerts]
{alerts}

[status_page]
enabled = no
{extra}
"""


def write_config(directory: str, node: str = "", thresholds: str = "", alerts: str = "", extra: str = "", mode: int = 0o600,
                 text: Optional[str] = None) -> str:
    path = os.path.join(directory, "config.ini")
    content = text if text is not None else BASE_CONFIG.format(
        state_dir=os.path.join(directory, "state"), node=node, thresholds=thresholds, alerts=alerts, extra=extra,
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, mode)
    return path


def make_config(directory: str, **kwargs: Any) -> Config:
    return load_config(write_config(directory, **kwargs))


class TempDirMixin:
    """Gives each test a private temporary directory in self.tmp."""

    def setUp(self) -> None:  # noqa: N802
        self._tmp = tempfile.TemporaryDirectory(prefix="bw-test-")
        self.tmp = self._tmp.name
        os.chmod(self.tmp, 0o700)

    def tearDown(self) -> None:  # noqa: N802
        self._tmp.cleanup()


class LocalServer:
    """A tiny HTTP server on 127.0.0.1 whose behaviour each test defines."""

    def __init__(self, handler: Callable[[http.server.BaseHTTPRequestHandler], None]) -> None:
        self.requests: List[Dict[str, Any]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
                handler(self)

            do_GET = do_POST = _serve  # noqa: N815

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def reply(handler: http.server.BaseHTTPRequestHandler, status: int = 200, body: bytes = b"", content_type: str = "application/json",
          headers: Optional[Dict[str, str]] = None) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def rpc_result(result: Dict[str, Any]) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": "0", "result": result}).encode()
