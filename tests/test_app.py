"""The assembled service: threads, status page, heartbeat, systemd notifications, shutdown."""

from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import threading
import time
import unittest
from typing import List

from beldex_watchdog import sdnotify, sim
from beldex_watchdog.alerts import Alert, Channel
from beldex_watchdog.app import StartupError, Watchdog, overall_state
from beldex_watchdog.config import load_config

from .helpers import LocalServer, TempDirMixin, reply

TOKEN = "123456789:" + "A" * 35


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Recorder(Channel):
    name = "recorder"

    def __init__(self) -> None:
        self.texts: List[str] = []

    def send(self, alert: Alert, text: str) -> None:
        self.texts.append(text)


class Overall(unittest.TestCase):
    def test_the_worst_node_decides(self) -> None:
        self.assertEqual(overall_state([{"state": "healthy"}, {"state": "healthy"}]), "healthy")
        self.assertEqual(overall_state([{"state": "healthy"}, {"state": "degraded"}]), "degraded")
        self.assertEqual(overall_state([{"state": "starting"}]), "degraded")
        self.assertEqual(overall_state([{"state": "healthy"}, {"state": "wedged"}]), "critical")
        self.assertEqual(overall_state([{"state": "down"}]), "critical")
        self.assertEqual(overall_state([]), "unknown")

    def test_paused_nodes_do_not_count(self) -> None:
        future = time.time() + 600
        self.assertEqual(overall_state([{"state": "wedged", "paused_until": future}, {"state": "healthy"}]), "healthy")
        self.assertEqual(overall_state([{"state": "wedged", "paused_until": future}]), "paused")


class SystemdNotify(TempDirMixin, unittest.TestCase):
    def test_messages_reach_the_notify_socket(self) -> None:
        path = os.path.join(self.tmp, "notify.sock")
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind(path)
        receiver.settimeout(2)
        self.addCleanup(receiver.close)
        os.environ["NOTIFY_SOCKET"] = path
        self.addCleanup(os.environ.pop, "NOTIFY_SOCKET", None)
        self.assertTrue(sdnotify.ready("watching 1 node(s)"))
        self.assertEqual(receiver.recv(256), b"READY=1\nSTATUS=watching 1 node(s)")
        self.assertTrue(sdnotify.keepalive())
        self.assertEqual(receiver.recv(256), b"WATCHDOG=1")

    def test_without_systemd_it_is_a_no_op(self) -> None:
        os.environ.pop("NOTIFY_SOCKET", None)
        self.assertFalse(sdnotify.keepalive())
        os.environ["NOTIFY_SOCKET"] = os.path.join(self.tmp, "missing.sock")
        self.addCleanup(os.environ.pop, "NOTIFY_SOCKET", None)
        self.assertFalse(sdnotify.keepalive(), "a missing socket must not raise")


class Service(TempDirMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.sim_port = free_port()
        sim.update_control(self.tmp, port=self.sim_port, block_time=1.0, owner_pid=os.getpid())
        sim.spawn(self.tmp)
        self.heartbeat = LocalServer(lambda h: reply(h, body=b"OK", content_type="text/plain"))
        self.addCleanup(self.heartbeat.close)
        self.config_path = os.path.join(self.tmp, "config.ini")

    def tearDown(self) -> None:
        sim.stop_sim(self.tmp)
        super().tearDown()

    def write(self, page_port: int = 0) -> None:
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[watchdog]\nhost_label = app-test\ninterval = 1s\nstate_dir = %s\n\n"
                "[node:sim]\nrpc_url = http://127.0.0.1:%d\npid_file = %s\nprocess_name = beldexd-sim\nmaster_node = yes\n\n"
                "[thresholds]\nrpc_timeout = 1s\n\n[status_page]\nenabled = yes\nport = %d\n\n"
                "[heartbeat]\nurl = %s/ping/secret-heartbeat-id\ninterval = 10s\n\n"
                "[telegram]\nbot_token = %s\nchat_id = 42\n"
                % (os.path.join(self.tmp, "state"), self.sim_port, os.path.join(self.tmp, "sim.pid"), page_port, self.heartbeat.url, TOKEN)
            )
        os.chmod(self.config_path, 0o600)

    def wait_for(self, condition, timeout: float = 15.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return True
            time.sleep(0.05)
        return False

    def test_the_service_runs_reports_and_shuts_down_cleanly(self) -> None:
        self.write()
        recorder = Recorder()
        notify_path = os.path.join(self.tmp, "notify.sock")
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind(notify_path)
        receiver.settimeout(5)
        self.addCleanup(receiver.close)
        os.environ["NOTIFY_SOCKET"] = notify_path
        self.addCleanup(os.environ.pop, "NOTIFY_SOCKET", None)

        watchdog = Watchdog(load_config(self.config_path), channels=[recorder])
        watchdog.start()
        supervisor = threading.Thread(target=watchdog.supervise, daemon=True)
        supervisor.start()
        try:
            self.assertTrue(self.wait_for(lambda: watchdog.monitors[0].state == "healthy"), watchdog.monitors[0].snapshot)
            assert watchdog.status_server is not None
            conn = http.client.HTTPConnection("127.0.0.1", watchdog.status_server.port, timeout=5)
            conn.request("GET", "/api/status")
            page = conn.getresponse().read().decode()
            conn.close()
            status = json.loads(page)
            self.assertEqual(status["overall"], "healthy")
            self.assertEqual(status["nodes"][0]["name"], "sim")
            self.assertEqual(status["alerts"]["channels"], ["recorder"])
            self.assertTrue(status["heartbeat"])
            self.assertNotIn(TOKEN, page)
            self.assertNotIn("secret-heartbeat-id", page)
            self.assertEqual(receiver.recv(256).split(b"\n")[0], b"WATCHDOG=1", "systemd is told the watchdog is alive")
            self.assertTrue(self.wait_for(lambda: len(self.heartbeat.requests) >= 1))
            self.assertEqual(self.heartbeat.requests[0]["path"], "/ping/secret-heartbeat-id")
            self.assertTrue(self.wait_for(lambda: any("Watchdog started" in text for text in recorder.texts)))
        finally:
            watchdog.shutdown()
            supervisor.join(5)

        state_dir = os.path.join(self.tmp, "state")
        for name in ("state.json", "status.json"):
            path = os.path.join(state_dir, name)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, name)
            with open(path, encoding="utf-8") as handle:
                content = handle.read()
            self.assertNotIn(TOKEN, content)
            self.assertNotIn("secret-heartbeat-id", content)
        with open(os.path.join(state_dir, "state.json"), encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertTrue(saved["nodes"]["sim"]["armed"])
        self.assertEqual([event["kind"] for event in saved["events"]][0], "started")
        self.assertEqual(saved["events"][-1]["kind"], "stopped")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", watchdog.status_server.port if watchdog.status_server else 1), timeout=1).close()

    def test_a_busy_status_port_is_a_clear_startup_error(self) -> None:
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        self.addCleanup(blocker.close)
        self.write(page_port=blocker.getsockname()[1])
        watchdog = Watchdog(load_config(self.config_path), channels=[])
        try:
            with self.assertRaises(StartupError) as caught:
                watchdog.start()
            self.assertIn("status page could not listen", str(caught.exception))
        finally:
            watchdog.shutdown()

    def test_an_unusable_state_directory_is_a_clear_startup_error(self) -> None:
        self.write()
        state_dir = os.path.join(self.tmp, "state")
        os.makedirs(state_dir)
        os.chmod(state_dir, 0o777)
        with self.assertRaises(StartupError) as caught:
            Watchdog(load_config(self.config_path), channels=[])
        self.assertIn("writable by other users", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
