"""Against a real systemd.

These tests start throw-away services in the current user's own systemd
session (`systemd-run --user`), so they need no root and touch nothing system
wide. They are skipped where no such session is reachable (most containers).

They cover what the simulated demo cannot: systemd's real answers to
`systemctl show`, a real `systemctl restart` of a service that ignores SIGTERM
(systemd has to kill it after its stop timeout), the READY and keep-alive
messages of `Type=notify`, and the system-call filters from the unit file.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import sys
import tempfile
import time
import unittest
from typing import Any, Callable, List

from beldex_watchdog import sim
from beldex_watchdog.alerts import Alert, Channel
from beldex_watchdog.app import Watchdog
from beldex_watchdog.config import load_config
from beldex_watchdog.util import resolve_executable, run_command

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIM = os.path.join(PROJECT, "beldex_watchdog", "sim.py")

# The settings from deploy/beldex-watchdog.service that work without root.
# (The mount and capability settings need a system service and are left out.)
UNIT_FILE_FILTERS = [
    "NoNewPrivileges=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes", "SystemCallArchitectures=native", "SystemCallFilter=@system-service",
    "SystemCallFilter=~@privileged @resources", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "UMask=0077",
]


def user_systemd_available() -> bool:
    if not os.environ.get("XDG_RUNTIME_DIR") or resolve_executable("systemd-run") is None:
        return False
    return run_command(["systemctl", "--user", "show", "--property=Version"], 5.0).ok


def systemctl(*args: str, timeout: float = 30.0) -> Any:
    return run_command(["systemctl", "--user"] + list(args), timeout)


def show(unit: str, prop: str) -> str:
    return systemctl("show", "--property=" + prop, "--value", "--", unit).stdout.strip()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(condition: Callable[[], bool], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.2)
    return False


class Recorder(Channel):
    name = "recorder"

    def __init__(self) -> None:
        self.titles: List[str] = []

    def send(self, alert: Alert, text: str) -> None:
        self.titles.append(alert.title)


@unittest.skipUnless(user_systemd_available(), "needs a systemd user session")
class RealSystemd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="bw-systemd-")
        os.chmod(self.tmp, 0o700)
        self.port = free_port()
        tag = secrets.token_hex(4)
        self.sim_unit = "bw-test-sim-%s.service" % tag
        self.watchdog_unit = "bw-test-watchdog-%s.service" % tag
        sim.update_control(self.tmp, port=self.port, block_time=1.0)
        started = run_command(
            ["systemd-run", "--user", "--quiet", "--unit=" + self.sim_unit, "-p", "TimeoutStopSec=3", "-p", "Restart=no", "--",
             sys.executable, "-I", SIM, "serve", "--fresh", "--dir", self.tmp, "--port", str(self.port)],
            30.0,
        )
        self.assertTrue(started.ok, started.describe_failure())
        self.assertTrue(wait_for(self.sim_answers, 15), "the simulated daemon did not start under systemd")
        self.config_path = os.path.join(self.tmp, "config.ini")
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[watchdog]\nhost_label = systemd-test\ninterval = 1s\nstate_dir = %s\n\n"
                "[node:sim]\nrpc_url = http://127.0.0.1:%d\nunit = %s\nsystemd_scope = user\nmaster_node = yes\nauto_restart = yes\n\n"
                "[thresholds]\nrpc_timeout = 1s\nwedge_after = 4s\nwedge_min_failures = 3\nstartup_grace = 3s\nrestart_timeout = 40s\n\n"
                "[alerts]\nnotify_on_start = no\n\n[status_page]\nenabled = no\n\n[diagnostics]\njournal_lines = 20\n"
                % (os.path.join(self.tmp, "state"), self.port, self.sim_unit)
            )
        os.chmod(self.config_path, 0o600)

    def tearDown(self) -> None:
        for unit in (self.watchdog_unit, self.sim_unit):
            systemctl("stop", "--", unit, timeout=30.0)
            systemctl("reset-failed", "--", unit)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sim_answers(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.3):
                return True
        except OSError:
            return False

    def test_a_hung_service_is_found_and_restarted_through_systemd(self) -> None:
        recorder = Recorder()
        watchdog = Watchdog(load_config(self.config_path), channels=[recorder])
        monitor = watchdog.monitors[0]
        self.assertEqual(monitor.node.restart_command, ("systemctl", "--user", "--no-ask-password", "restart", "--", self.sim_unit))
        watchdog.start()
        try:
            self.assertTrue(wait_for(lambda: monitor.state == "healthy", 20), monitor.snapshot["checks"])
            first_pid = int(show(self.sim_unit, "MainPID"))
            process = monitor.snapshot["process"]
            self.assertEqual((process["state"], process["detail"], process["pid"]), ("running", "active (running)", first_pid))

            sim.update_control(self.tmp, mode="wedge")  # from now on it ignores SIGTERM too, like the real hang
            self.assertTrue(wait_for(lambda: monitor.last_restart_ok is not None, 60), "no restart was attempted")
            self.assertTrue(monitor.last_restart_ok, "systemctl restart failed")
            self.assertTrue(wait_for(lambda: monitor.state == "healthy", 30), monitor.snapshot["checks"])
            second_pid = int(show(self.sim_unit, "MainPID"))
            self.assertNotEqual(first_pid, second_pid, "systemd should have started a new process")
            self.assertEqual(show(self.sim_unit, "ActiveState"), "active")
            self.assertEqual(monitor.snapshot["process"]["pid"], second_pid)
            self.assertTrue(wait_for(lambda: "RPC: back to normal" in recorder.titles, 15), recorder.titles)
        finally:
            watchdog.shutdown()
        self.assertEqual(recorder.titles[:2], ["Not responding (hung)", "Restarted the node (the daemon is hung)"])
        self.assertEqual(len(monitor.restart_history), 1)
        bundles = os.listdir(os.path.join(self.tmp, "state", "diagnostics"))
        self.assertEqual(len(bundles), 1)
        files = os.listdir(os.path.join(self.tmp, "state", "diagnostics", bundles[0]))
        self.assertIn("threads.tsv", files)
        self.assertIn("journal_tail.txt", files, "the service's own log lines are part of the evidence")

    def test_the_watchdog_itself_runs_as_a_notify_service_under_the_unit_files_filters(self) -> None:
        command = ["systemd-run", "--user", "--quiet", "--unit=" + self.watchdog_unit, "--working-directory=" + PROJECT,
                   "-p", "Type=notify", "-p", "NotifyAccess=main", "-p", "WatchdogSec=6", "-p", "TimeoutStartSec=30", "-p", "TimeoutStopSec=20"]
        for setting in UNIT_FILE_FILTERS:
            command += ["-p", setting]
        command += ["--", sys.executable, "-m", "beldex_watchdog", "--config", self.config_path, "run"]
        # For Type=notify, systemd-run only returns once the service has said READY=1.
        started = run_command(command, 45.0)
        self.assertTrue(started.ok, "the service never reported that it was ready: %s" % started.describe_failure())
        status_file = os.path.join(self.tmp, "state", "status.json")

        def status() -> Any:
            try:
                with open(status_file, encoding="utf-8") as handle:
                    return json.load(handle)
            except (OSError, ValueError):
                return {}

        def node_state() -> str:
            nodes = status().get("nodes") or [{}]
            return str(nodes[0].get("state"))

        def event_kinds() -> List[str]:
            return [event.get("kind") for event in status().get("events") or []]

        self.assertTrue(wait_for(lambda: node_state() == "healthy", 25), status())
        self.assertIn("sim: healthy", show(self.watchdog_unit, "StatusText"))

        sim.update_control(self.tmp, mode="wedge")
        self.assertTrue(wait_for(lambda: "restart_done" in event_kinds(), 60), event_kinds())
        self.assertTrue(wait_for(lambda: node_state() == "healthy", 40), status())
        # Well past WatchdogSec by now: had the keep-alive messages stopped, systemd would have killed the service.
        self.assertEqual(show(self.watchdog_unit, "ActiveState"), "active")
        self.assertEqual(show(self.watchdog_unit, "NRestarts"), "0")
        self.assertEqual(show(self.sim_unit, "ActiveState"), "active")

        stopped = systemctl("stop", "--", self.watchdog_unit, timeout=40.0)
        self.assertTrue(stopped.ok, stopped.describe_failure())
        with open(os.path.join(self.tmp, "state", "state.json"), encoding="utf-8") as handle:
            kinds = [event["kind"] for event in json.load(handle)["events"]]
        self.assertEqual(kinds[-1], "stopped", "the service did not shut down cleanly")
        self.assertIn("diagnostics", kinds)


if __name__ == "__main__":
    unittest.main()
