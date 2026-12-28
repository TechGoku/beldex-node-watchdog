#!/usr/bin/env python3
"""A pretend beldexd for demos and tests. It is NOT a Beldex node.

It answers the few JSON-RPC calls the watchdog makes, on this machine only, and
can be told to misbehave in the ways a real daemon does:

  mode   ok        normal answers
         wedge     accepts connections, never answers, ignores SIGTERM (the real hang)
         error     answers HTTP 500
         garbage   answers with something that is not JSON
         slow      answers after a delay

  flags  stall, behind, no_peers, low_disk, no_storage, no_belnet, not_mn,
         decommissioned, deregistered, unfunded, proof_stale

This file is deliberately self-contained (standard library only, no imports from
the watchdog) so it can be run on its own:  python3 -I sim.py serve --dir DIR
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

MODES = ("ok", "wedge", "error", "garbage", "slow")
FLAGS = (
    "stall", "behind", "no_peers", "low_disk", "no_storage", "no_belnet", "not_mn",
    "decommissioned", "deregistered", "unfunded", "proof_stale",
)
PUBKEY = "5151515151515151515151515151515151515151515151515151515151515151"
PROCESS_NAME = "beldexd-sim"
DEFAULT_BASE_HEIGHT = 6_053_000


def _control_path(directory: str) -> str:
    return os.path.join(directory, "sim-control.json")


def _pid_path(directory: str) -> str:
    return os.path.join(directory, "sim.pid")


def _write_json(path: str, data: Dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(tmp, path)


def read_control(directory: str) -> Dict[str, Any]:
    try:
        with open(_control_path(directory), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("mode", "ok")
    data.setdefault("flags", [])
    data.setdefault("delay", 5.0)
    data.setdefault("block_time", 30.0)
    data.setdefault("epoch", time.time())
    data.setdefault("base_height", DEFAULT_BASE_HEIGHT)
    data.setdefault("port", 19991)
    return data


def current_height(control: Dict[str, Any], now: Optional[float] = None) -> int:
    if "stall" in control["flags"] and control.get("stall_height"):
        return int(control["stall_height"])
    now = time.time() if now is None else now
    return int(control["base_height"] + max(0.0, now - control["epoch"]) / max(0.1, control["block_time"]))


def update_control(directory: str, mode: Optional[str] = None, add: List[str] = (), remove: List[str] = (),  # type: ignore[assignment]
                   clear: bool = False, **extra: Any) -> Dict[str, Any]:
    control = read_control(directory)
    if mode is not None:
        if mode not in MODES:
            raise ValueError("unknown mode %r (choose from %s)" % (mode, ", ".join(MODES)))
        control["mode"] = mode
    flags = [] if clear else list(control["flags"])
    for flag in add:
        if flag not in FLAGS:
            raise ValueError("unknown flag %r (choose from %s)" % (flag, ", ".join(FLAGS)))
        if flag == "stall" and "stall" not in flags:
            control["stall_height"] = current_height(control)
        if flag not in flags:
            flags.append(flag)
    flags = [flag for flag in flags if flag not in remove]
    if "stall" not in flags and control.get("stall_height"):
        # Resume counting from the frozen height instead of jumping ahead.
        control["base_height"] = int(control.pop("stall_height"))
        control["epoch"] = time.time()
    control["flags"] = flags
    control.update(extra)
    _write_json(_control_path(directory), control)
    return control


def _set_process_name(name: str) -> None:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(15, ctypes.c_char_p(name.encode("ascii")[:15]), 0, 0, 0)  # PR_SET_NAME
    except (OSError, AttributeError, ValueError):
        pass


class _Node:
    """Builds the replies. All numbers are invented but shaped like the real thing."""

    def __init__(self, directory: str) -> None:
        self.directory = directory
        self.started = int(time.time())

    def control(self) -> Dict[str, Any]:
        return read_control(self.directory)

    def get_info(self, control: Dict[str, Any]) -> Dict[str, Any]:
        now = int(time.time())
        flags = control["flags"]
        height = current_height(control)
        is_mn = "not_mn" not in flags
        info: Dict[str, Any] = {
            "status": "OK",
            "height": height,
            "target_height": height + 500 if "behind" in flags else max(0, height - 12),
            "nettype": "mainnet",
            "mainnet": True,
            "POS": True,
            "target": int(control["block_time"]) or 1,
            "version": "7.0.4-sim",
            "tx_pool_size": 0,
            "database_size": 57_000_000_000,
            "master_node": is_mn,
            "start_time": self.started,
            "free_space": 2 * 1024**3 if "low_disk" in flags else 44 * 1024**3,
            "outgoing_connections_count": 0 if "no_peers" in flags else 8,
            "incoming_connections_count": 0 if "no_peers" in flags else 23,
            "alt_blocks_count": 0,
        }
        if is_mn:
            info["last_storage_server_ping"] = now - (2400 if "no_storage" in flags else 7)
            info["last_belnet_ping"] = now - (2400 if "no_belnet" in flags else 3)
        info["status_line"] = "v7.0.4-sim; Height: %d, MN: %s" % (height, "active" if is_mn else "no")
        return info

    def master_node_state(self, control: Dict[str, Any]) -> Dict[str, Any]:
        now = int(time.time())
        flags = control["flags"]
        height = current_height(control)
        state: Dict[str, Any] = {
            "master_node_pubkey": PUBKEY,
            "pubkey_ed25519": PUBKEY,
            "public_ip": "203.0.113.10",  # documentation range: never a real host
            "storage_port": 29090,
            "storage_lmq_port": 29089,
            "quorumnet_port": 19095,
            "master_node_version": [7, 0, 4],
            "storage_server_version": [2, 4, 1],
            "belnet_version": [0, 9, 8],
        }
        if "deregistered" in flags:
            return state
        decommissioned = "decommissioned" in flags
        funded = "unfunded" not in flags
        state.update(
            {
                "registration_height": height - 50_000,
                "registration_hf_version": 21,
                "requested_unlock_height": 0,
                "funded": funded,
                "active": funded and not decommissioned,
                "state_height": height - 20 if decommissioned else height - 50_000,
                "decommission_count": 1 if decommissioned else 0,
                "earned_downtime_blocks": 300 if decommissioned else 2880,
                "last_uptime_proof": now - (6600 if "proof_stale" in flags else 60 + now % 1800),
                "total_contributed": 10_000_000_000_000 if funded else 6_000_000_000_000,
                "staking_requirement": 10_000_000_000_000,
                "operator_address": "bx" + "S" * 95,
                "swarm": "ffffffffffffffff",
            }
        )
        if decommissioned:
            state["last_decommission_reason_consensus_all"] = 0x01 | 0x08
        return state

    def answer(self, method: str, params: Any, control: Dict[str, Any]) -> Dict[str, Any]:
        if method in ("get_info", "getinfo"):
            return {"result": self.get_info(control)}
        height = current_height(control)
        if method == "get_master_node_status":
            if "not_mn" in control["flags"]:
                return {"result": {"status": "Not a master node", "height": height - 1}}
            return {"result": {"status": "OK", "height": height - 1, "master_node_state": self.master_node_state(control)}}
        if method in ("get_master_nodes", "get_n_master_nodes", "get_all_master_nodes"):
            wanted = params.get("master_node_pubkeys") if isinstance(params, dict) else None
            states = [self.master_node_state(control)] if (not wanted or PUBKEY in wanted) and "deregistered" not in control["flags"] else []
            return {"result": {"status": "OK", "height": height - 1, "master_node_states": states}}
        return {"error": {"code": -32601, "message": "Method not found"}}


def serve(directory: str, port: int, detach: bool = False, fresh: bool = False) -> int:
    if fresh:
        update_control(directory, mode="ok")  # a newly started process is never hung
    node = _Node(directory)
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        server_version = "beldexd-sim"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _reply(self, status: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/json_rpc":
                self._reply(404, b"not found", "text/plain")
                return
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 1 << 20)
                request = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._reply(400, b"bad request", "text/plain")
                return
            control = node.control()
            # The hang: hold the connection open and say nothing, like the real thing.
            while control["mode"] == "wedge" and not stop.is_set():
                time.sleep(0.2)
                control = node.control()
            if stop.is_set():
                return
            if control["mode"] == "slow":
                time.sleep(float(control.get("delay", 5.0)))
            if control["mode"] == "error":
                self._reply(500, b"internal error", "text/plain")
                return
            if control["mode"] == "garbage":
                self._reply(200, b"<html>this is not JSON</html>", "text/html")
                return
            payload = {"jsonrpc": "2.0", "id": request.get("id", "0") if isinstance(request, dict) else "0"}
            method = request.get("method") if isinstance(request, dict) else None
            payload.update(node.answer(str(method), request.get("params") if isinstance(request, dict) else None, control))
            self._reply(200, json.dumps(payload).encode("utf-8"))

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    try:
        server = Server(("127.0.0.1", port), Handler)  # loopback only, always
    except OSError as exc:
        print("sim: cannot listen on 127.0.0.1:%d (%s)" % (port, exc.strerror or exc), file=sys.stderr)
        return 1
    if detach:
        # The port is already bound, so a failure above was reported by the
        # foreground process. Now continue in the background like a daemon.
        if os.fork() > 0:
            os._exit(0)
        os.setsid()
    _set_process_name(PROCESS_NAME)
    node.started = int(time.time())

    def on_term(signum: int, frame: Any) -> None:
        if node.control()["mode"] == "wedge":
            return  # a hung daemon does not react to SIGTERM
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    # A few parked worker threads, so a diagnostics capture looks like a real daemon's.
    parked = threading.Condition()

    def worker() -> None:
        with parked:
            parked.wait_for(stop.is_set)

    for index in range(6):
        threading.Thread(target=worker, name="worker-%d" % index, daemon=True).start()

    def follow_owner() -> None:
        """End with the demo that started us, so a killed demo never leaves a stray simulator."""
        while not stop.wait(1.0):
            owner = node.control().get("owner_pid")
            orphaned = isinstance(owner, int) and owner > 0 and not os.path.isdir("/proc/%d" % owner)
            if orphaned or not os.path.isdir(directory):  # the demo is gone, or its folder was removed
                stop.set()
                server.shutdown()
                return

    threading.Thread(target=follow_owner, name="owner-watch", daemon=True).start()

    update_control(directory, port=port)
    with open(_pid_path(directory), "w", encoding="utf-8") as handle:
        handle.write("%d\n" % os.getpid())
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        with parked:
            parked.notify_all()
        try:
            os.unlink(_pid_path(directory))
        except OSError:
            pass
    return 0


def _read_pid(directory: str) -> Optional[int]:
    try:
        with open(_pid_path(directory), "r", encoding="utf-8") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None


def _is_our_sim(pid: int, directory: str) -> bool:
    """Only ever signal a process that really is the simulator for this directory."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as handle:
            argv = handle.read().split(b"\x00")
    except OSError:
        return False
    return b"serve" in argv and os.path.abspath(directory).encode() in argv


def _alive(pid: int) -> bool:
    try:
        with open("/proc/%d/stat" % pid, "r", encoding="utf-8", errors="replace") as handle:
            state = handle.read().rsplit(")", 1)[-1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def stop_sim(directory: str, grace: float = 2.0) -> bool:
    """Stop the simulator: SIGTERM first, SIGKILL if it does not react (as systemd does)."""
    pid = _read_pid(directory)
    if pid is None or not _is_our_sim(pid, directory):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and _alive(pid):
        time.sleep(0.05)
    if _alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and _alive(pid):
            time.sleep(0.05)
    try:
        os.unlink(_pid_path(directory))
    except OSError:
        pass
    return True


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def spawn(directory: str, port: Optional[int] = None, wait: float = 8.0) -> int:
    """Start the simulator as its own detached process and wait until it listens."""
    directory = os.path.abspath(directory)
    control = read_control(directory)
    port = int(port or control["port"])
    log_path = os.path.join(directory, "sim.log")
    try:
        os.unlink(_pid_path(directory))
    except OSError:
        pass
    with open(log_path, "ab") as log_file:
        launcher = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [sys.executable, "-I", os.path.abspath(__file__), "serve", "--detach", "--dir", directory, "--port", str(port)],
            stdin=subprocess.DEVNULL, stdout=log_file, stderr=log_file, close_fds=True, start_new_session=True, timeout=wait + 5,
        )
    if launcher.returncode != 0:
        reason = ""
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
                lines = [line.strip() for line in handle if line.strip()]
            reason = lines[-1] if lines else ""
        except OSError:
            pass
        raise RuntimeError(reason or "the simulator could not start (see %s)" % log_path)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        pid = _read_pid(directory)
        if pid is not None and _is_our_sim(pid, directory) and _port_open(port):
            return pid
        time.sleep(0.05)
    raise RuntimeError("the simulator did not start listening on port %d" % port)


def restart(directory: str) -> int:
    """What `systemctl restart` does for the real daemon; a restart also clears a hang."""
    stop_sim(directory)
    update_control(directory, mode="ok")
    return spawn(directory)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sim.py", description="Pretend beldexd for demos and tests (not a real node).")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "spawn"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--dir", required=True)
        cmd.add_argument("--port", type=int, default=None)
        if name == "serve":
            cmd.add_argument("--detach", action="store_true", help="keep running in the background")
            cmd.add_argument("--fresh", action="store_true", help="start in normal mode even if the last run was told to hang")
    for name in ("restart", "stop"):
        sub.add_parser(name).add_argument("--dir", required=True)
    cmd = sub.add_parser("set")
    cmd.add_argument("--dir", required=True)
    cmd.add_argument("--mode", choices=MODES)
    cmd.add_argument("--flag", action="append", default=[], choices=FLAGS)
    cmd.add_argument("--unflag", action="append", default=[], choices=FLAGS)
    cmd.add_argument("--clear", action="store_true", help="remove every flag")
    args = parser.parse_args(argv)
    directory = os.path.abspath(args.dir)
    try:
        if args.command == "serve":
            return serve(directory, int(args.port or read_control(directory)["port"]), args.detach, args.fresh)
        if args.command == "spawn":
            print(spawn(directory, args.port))
        elif args.command == "restart":
            print(restart(directory))
        elif args.command == "stop":
            return 0 if stop_sim(directory) else 1
        elif args.command == "set":
            control = update_control(directory, args.mode, args.flag, args.unflag, args.clear)
            print("mode=%s flags=%s" % (control["mode"], ",".join(control["flags"]) or "-"))
    except (RuntimeError, ValueError) as exc:
        print("sim: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
