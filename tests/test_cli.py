"""The command line, exercised against the simulated node."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import stat
import sys
import time
import unittest
from typing import List, Tuple

from beldex_watchdog import cli, sim
from beldex_watchdog.config import load_config
from beldex_watchdog.render import exit_code_for, render_status
from beldex_watchdog.util import resolve_executable

from .helpers import TempDirMixin


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_cli(argv: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:  # argparse exits on bad usage
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class SimulatorCase(TempDirMixin, unittest.TestCase):
    """Starts a simulated node and writes a config that points at it. Holds no tests itself."""

    def setUp(self) -> None:
        super().setUp()
        self.port = free_port()
        sim.update_control(self.tmp, port=self.port, block_time=1.0, owner_pid=os.getpid())
        sim.spawn(self.tmp)
        self.config = os.path.join(self.tmp, "config.ini")
        with open(self.config, "w", encoding="utf-8") as handle:
            handle.write(
                "[watchdog]\nhost_label = cli-test\nstate_dir = %s\n\n"
                "[node:sim]\nrpc_url = http://127.0.0.1:%d\npid_file = %s\nprocess_name = beldexd-sim\nmaster_node = yes\n\n"
                "[thresholds]\nrpc_timeout = 1s\nstartup_grace = 0s\n\n[status_page]\nenabled = no\n"
                % (os.path.join(self.tmp, "state"), self.port, os.path.join(self.tmp, "sim.pid"))
            )
        os.chmod(self.config, 0o600)

    def tearDown(self) -> None:
        sim.stop_sim(self.tmp)  # before the folder it lives in is removed
        super().tearDown()

    def check(self) -> Tuple[int, str]:
        code, out, _ = run_cli(["--config", self.config, "check"])
        self.assertNotIn("\x1b[", out, "no colour codes when the output is not a terminal")
        return code, " ".join(out.split())  # undo line wrapping so phrases can be matched


class WithSimulator(SimulatorCase):
    def test_check_reports_a_healthy_node(self) -> None:
        code, out = self.check()
        self.assertEqual(code, 0, out)
        for expected in ("sim", "HEALTHY", "RPC", "Process", "Master node", "Uptime proof", "Storage server", "Disk space"):
            self.assertIn(expected, out)

    def test_check_sees_a_hang_at_once_and_exits_2(self) -> None:
        sim.update_control(self.tmp, mode="wedge")
        code, out = self.check()
        self.assertEqual(code, 2, out)
        self.assertIn("HUNG", out)
        self.assertIn("its process is still running", out)

    def test_check_distinguishes_warning_from_critical(self) -> None:
        sim.update_control(self.tmp, add=["low_disk"])
        code, out = self.check()
        self.assertEqual(code, 2, out)
        self.assertIn("Disk almost full", out)
        sim.update_control(self.tmp, clear=True, add=["no_storage"])
        self.assertEqual(self.check()[0], 2)
        sim.update_control(self.tmp, clear=True, add=["decommissioned"])
        code, out = self.check()
        self.assertEqual(code, 2)
        self.assertIn("DECOMMISSIONED", out)
        self.assertIn("missed uptime proofs", out)
        sim.update_control(self.tmp, clear=True, add=["deregistered"])
        code, out = self.check()
        self.assertEqual(code, 1, out)
        self.assertIn("not registered yet", out)

    def test_check_reports_a_stopped_daemon(self) -> None:
        sim.stop_sim(self.tmp)
        code, out = self.check()
        self.assertEqual(code, 2, out)
        self.assertIn("STOPPED", out)

    def test_check_json_is_machine_readable_and_leaves_no_trace(self) -> None:
        code, out, _ = run_cli(["--config", self.config, "check", "--json"])
        status = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(status["nodes"][0]["state"], "healthy")
        self.assertEqual(status["overall"], "healthy")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "state", "state.json")), "check must not write state")

    def test_pause_and_resume(self) -> None:
        code, out, _ = run_cli(["--config", self.config, "pause", "30m"])
        self.assertEqual(code, 0)
        self.assertIn("Paused node sim", out)
        code, out, _ = run_cli(["--config", self.config, "check", "--json"])
        self.assertGreater(json.loads(out)["nodes"][0]["paused_until"], time.time() + 1700)
        self.assertEqual(run_cli(["--config", self.config, "resume"])[0], 0)
        _, out, _ = run_cli(["--config", self.config, "check", "--json"])
        self.assertIsNone(json.loads(out)["nodes"][0]["paused_until"])
        code, _, err = run_cli(["--config", self.config, "pause", "nosuchnode", "30m"])
        self.assertEqual(code, 3)
        code, _, err = run_cli(["--config", self.config, "pause", "1s"])
        self.assertEqual(code, 3)
        self.assertIn("between 10s and 7d", err)

    def test_status_needs_a_running_watchdog(self) -> None:
        code, _, err = run_cli(["--config", self.config, "status"])
        self.assertEqual(code, 2)
        self.assertIn("not running", err)

    def test_test_alert_without_channels_explains_what_to_do(self) -> None:
        code, _, err = run_cli(["--config", self.config, "test-alert"])
        self.assertEqual(code, 3)
        self.assertIn("No alert channel is configured", err)


class RunningService(SimulatorCase):
    """The real entry point, started as its own process the way systemd would start it."""

    def test_run_watches_until_it_is_told_to_stop(self) -> None:
        import signal
        import subprocess

        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(self.config, "a", encoding="utf-8") as handle:
            handle.write("\n[alerts]\nnotify_on_start = no\n")
        with open(self.config, encoding="utf-8") as handle:
            text = handle.read().replace("[watchdog]\n", "[watchdog]\ninterval = 1s\n")
        with open(self.config, "w", encoding="utf-8") as handle:
            handle.write(text)
        proc = subprocess.Popen([sys.executable, "-m", "beldex_watchdog", "--config", self.config, "run"], cwd=project,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            status_file = os.path.join(self.tmp, "state", "status.json")
            deadline = time.monotonic() + 20
            healthy = False
            while time.monotonic() < deadline and not healthy:
                time.sleep(0.25)
                try:
                    with open(status_file, encoding="utf-8") as handle:
                        healthy = json.load(handle)["nodes"][0]["state"] == "healthy"
                except (OSError, ValueError, KeyError, IndexError):
                    pass
            self.assertTrue(healthy, "the service did not report a healthy node in time")
            code, out, _ = run_cli(["--config", self.config, "status"])
            self.assertEqual(code, 0, out)
            self.assertIn("HEALTHY", out)
            self.assertIn("Recent events", out)
            proc.send_signal(signal.SIGTERM)
            _, err = proc.communicate(timeout=20)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("Beldex Watchdog 0.1.0 started", err)
        self.assertIn("Beldex Watchdog stopped", err)
        self.assertNotIn("Traceback", err)
        with open(os.path.join(self.tmp, "state", "state.json"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["events"][-1]["kind"], "stopped")

    def test_test_alert_delivers_to_a_webhook_and_reports_failures(self) -> None:
        from .helpers import LocalServer, reply

        received = LocalServer(lambda h: reply(h, body=b"ok", content_type="text/plain"))
        self.addCleanup(received.close)
        with open(self.config, "a", encoding="utf-8") as handle:
            handle.write("\n[webhook]\nurl = %s/hook/private-token-123456\n" % received.url)
        code, out, err = run_cli(["--config", self.config, "test-alert"])
        self.assertEqual(code, 0, out + err)
        self.assertIn("webhook: delivered", out)
        payload = json.loads(received.requests[0]["body"])
        self.assertEqual((payload["title"], payload["severity"], payload["host"]), ("Test alert", "info", "cli-test"))
        received.close()
        code, out, err = run_cli(["--config", self.config, "test-alert"])
        self.assertEqual(code, 2)
        self.assertIn("webhook:", out)
        self.assertNotIn("private-token-123456", out + err, "a failed delivery must not print the address it was sent to")


class Basics(TempDirMixin, unittest.TestCase):
    def test_a_missing_config_gives_a_helpful_error_not_a_traceback(self) -> None:
        code, _, err = run_cli(["--config", os.path.join(self.tmp, "nope.ini"), "check"])
        self.assertEqual(code, 3)
        self.assertIn("does not exist", err)
        self.assertIn("init", err)
        self.assertNotIn("Traceback", err)

    def test_config_can_be_given_before_or_after_the_command(self) -> None:
        missing = os.path.join(self.tmp, "nope.ini")
        for argv in (["--config", missing, "check"], ["check", "--config", missing], ["check", "-c", missing]):
            with self.subTest(argv=argv):
                code, _, err = run_cli(argv)
                self.assertEqual(code, 3)
                self.assertIn(missing, err)

    def test_no_command_prints_help(self) -> None:
        code, out, _ = run_cli([])
        self.assertEqual(code, 3)
        self.assertIn("usage:", out)

    @unittest.skipUnless(resolve_executable("systemctl"), "needs systemctl")
    def test_init_writes_a_private_valid_config_and_never_overwrites(self) -> None:
        path = os.path.join(self.tmp, "etc", "config.ini")
        code, out, err = run_cli(["--config", path, "init", "--defaults"])
        self.assertEqual(code, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        config = load_config(path)
        self.assertFalse(config.nodes[0].auto_restart)
        self.assertIn("Next steps", out)
        code, _, err = run_cli(["--config", path, "init", "--defaults"])
        self.assertEqual(code, 3)
        self.assertIn("already exists", err)

    def answer(self, answers: List[str], secrets: List[str]) -> Tuple[int, str, str]:
        """Run the setup wizard as if someone typed these answers at a terminal."""
        from unittest import mock

        path = os.path.join(self.tmp, "wizard", "config.ini")
        typed, hidden = iter(answers), iter(secrets)
        with mock.patch("sys.stdin.isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=lambda prompt="": next(typed)), \
                mock.patch("getpass.getpass", side_effect=lambda prompt="": next(hidden)):
            return run_cli(["--config", path, "init"])

    def test_the_wizard_builds_a_working_config_and_keeps_secrets_off_the_screen(self) -> None:
        token = "123456789:" + "A" * 35
        state_dir = os.path.join(self.tmp, "state")
        answers = ["http://127.0.0.1:1", "none", "y", "/bin/sh -c true", "-1001234567890", state_dir, "y", "8899"]
        code, out, err = self.answer(answers, secrets=[token, ""])
        self.assertEqual(code, 0, out + err)
        self.assertNotIn(token, out + err, "a typed token must never be echoed back")
        path = os.path.join(self.tmp, "wizard", "config.ini")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        config = load_config(path)
        node = config.nodes[0]
        self.assertTrue(node.auto_restart)
        self.assertEqual(node.restart_command, ("/bin/sh", "-c", "true"))
        self.assertEqual(node.process_name, "beldexd")
        assert config.telegram is not None
        self.assertEqual((config.telegram.bot_token.reveal(), config.telegram.chat_id), (token, "-1001234567890"))
        self.assertIsNone(config.discord)
        self.assertEqual((config.status_page.enabled, config.status_page.port), (True, 8899))
        self.assertEqual(config.watchdog.state_dir, state_dir)
        self.assertIn("test-alert", out)

    def test_the_wizard_writes_nothing_when_the_answers_are_invalid(self) -> None:
        answers = ["http://127.0.0.1:1", "none", "n", "not-a-chat-id", os.path.join(self.tmp, "state"), "n"]
        code, out, err = self.answer(answers, secrets=["this-is-not-a-token", ""])
        self.assertEqual(code, 3)
        self.assertIn("nothing was written", err)
        self.assertNotIn("this-is-not-a-token", out + err)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "wizard")), [], "no half-written or temporary file may be left behind")

    def test_exit_codes_follow_the_worst_state(self) -> None:
        def status(state: str, check: str = "ok"):
            return {"nodes": [{"state": state, "checks": [{"status": check}]}]}

        self.assertEqual(exit_code_for(status("healthy")), 0)
        self.assertEqual(exit_code_for(status("degraded", "warn")), 1)
        self.assertEqual(exit_code_for(status("starting")), 1)
        self.assertEqual(exit_code_for(status("wedged", "crit")), 2)
        self.assertEqual(exit_code_for(status("down")), 2)

    def test_rendering_wraps_and_can_colour(self) -> None:
        status = {
            "generated_at": 1_800_000_000, "watchdog": {"version": "0.1.0", "host_label": "h"},
            "nodes": [{"name": "main", "state": "wedged", "unit": "beldex-node.service", "rpc_address": "http://127.0.0.1:19091",
                       "checks": [{"title": "Not responding (hung)", "status": "crit", "summary": "word " * 60, "advice": "Restart it."}],
                       "protection": {"any_restart": True, "auto_restart": True, "armed": True, "restarts_used": 1, "max_restarts": 3, "restart_window": 21600}}],
            "events": [{"ts": 1_800_000_000, "node": "main", "level": "crit", "message": "Restarting the node"}],
        }
        plain = render_status(status, colour=False, width=80)
        self.assertTrue(all(len(line) <= 80 for line in plain.split("\n")), plain)
        self.assertIn("HUNG", plain)
        self.assertIn("→ Restart it.", plain)
        self.assertIn("1 of 3 restarts used in 6h", plain)
        self.assertIn("\x1b[", render_status(status, colour=True))


class DemoEndToEnd(unittest.TestCase):
    def test_the_whole_story_hang_evidence_restart_recovery(self) -> None:
        argv = ["demo", "--once", "--no-page", "--pace", "1", "--sim-port", str(free_port())]
        code, out, err = run_cli(argv)
        self.assertEqual(code, 0, out + err)
        for expected in ("Not responding (hung)", "Restarted the node", "Evidence saved", "RPC: back to normal",
                         "Master node decommissioned", "Master node: back to normal", "every step behaved as expected"):
            self.assertIn(expected, out)
        self.assertLess(out.index("Not responding (hung)"), out.index("Restarted the node"))
        self.assertLess(out.index("Restarted the node"), out.index("RPC: back to normal"))


if __name__ == "__main__":
    unittest.main()
