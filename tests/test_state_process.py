"""Saved state, maintenance pauses, and reading process information from /proc."""

from __future__ import annotations

import json
import os
import stat
import time
import unittest
from typing import List, Sequence

from beldex_watchdog.config import load_config
from beldex_watchdog.process import NOT_RUNNING, RUNNING, UNKNOWN, ProcessInspector, process_age, sample_threads
from beldex_watchdog.state import PauseControl, StateStore
from beldex_watchdog.util import CommandResult

from .helpers import TempDirMixin, write_config


class Store(TempDirMixin, unittest.TestCase):
    def test_state_round_trips_and_files_are_private(self) -> None:
        directory = os.path.join(self.tmp, "state")
        store = StateStore(directory)
        store.load()
        store.put_node("main", {"armed": True, "restart_history": [1.0, 2.0]})
        store.add_event("main", "crit", "restart", "Restarting\nthe node \x1b[31m")
        store.save()
        self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(store.path).st_mode), 0o600)
        again = StateStore(directory)
        again.load()
        self.assertEqual(again.get_node("main"), {"armed": True, "restart_history": [1.0, 2.0]})
        self.assertEqual(again.events()[0]["message"], "Restarting the node  [31m", "event text is cleaned before it is stored")

    def test_a_damaged_state_file_is_set_aside_not_fatal(self) -> None:
        directory = os.path.join(self.tmp, "state")
        os.makedirs(directory, mode=0o700)
        for content in ("{not json", '{"version": 99, "nodes": {}}', '["a list"]'):
            with self.subTest(content=content):
                with open(os.path.join(directory, "state.json"), "w", encoding="utf-8") as handle:
                    handle.write(content)
                store = StateStore(directory)
                store.load()
                self.assertEqual(store.get_node("main"), {})
                self.assertTrue(any(name.startswith("state.json.damaged-") for name in os.listdir(directory)))

    def test_a_state_directory_others_can_write_to_is_refused(self) -> None:
        directory = os.path.join(self.tmp, "state")
        os.makedirs(directory)
        os.chmod(directory, 0o777)
        with self.assertRaises(PermissionError):
            StateStore(directory).load()

    def test_returned_state_is_a_copy(self) -> None:
        store = StateStore(os.path.join(self.tmp, "state"))
        store.load()
        store.put_node("main", {"restart_history": [1.0]})
        store.get_node("main")["restart_history"].append(99.0)
        self.assertEqual(store.get_node("main")["restart_history"], [1.0])

    def test_only_the_newest_events_are_kept(self) -> None:
        store = StateStore(os.path.join(self.tmp, "state"))
        store.load()
        for index in range(500):
            store.add_event("main", "info", "x", "event %d" % index)
        self.assertEqual(len(store.events()), 200)
        self.assertEqual(store.events()[-1]["message"], "event 499")


class Pauses(TempDirMixin, unittest.TestCase):
    def test_pause_and_resume(self) -> None:
        control = PauseControl(os.path.join(self.tmp, "state"))
        now = time.time()
        self.assertIsNone(control.paused_until("main", now))
        control.set("main", now + 600)
        self.assertAlmostEqual(control.paused_until("main", now) or 0, now + 600, places=3)
        self.assertIsNone(control.paused_until("other", now))
        self.assertIsNone(control.paused_until("main", now + 601), "a pause ends by itself")
        control.set("*", now + 300)
        self.assertIsNotNone(control.paused_until("other", now))
        control.clear("main")
        self.assertAlmostEqual(control.paused_until("main", now) or 0, now + 300, places=3)
        control.clear()
        self.assertIsNone(control.paused_until("main", now))

    def test_another_process_sees_the_pause(self) -> None:
        directory = os.path.join(self.tmp, "state")
        daemon_side = PauseControl(directory)
        now = time.time()
        self.assertIsNone(daemon_side.paused_until("main", now))
        PauseControl(directory).set("main", now + 600)  # what `beldex-watchdog pause` does
        self.assertIsNotNone(daemon_side.paused_until("main", now))

    def test_a_damaged_pause_file_means_not_paused(self) -> None:
        directory = os.path.join(self.tmp, "state")
        os.makedirs(directory, mode=0o700)
        with open(os.path.join(directory, "pause.json"), "w", encoding="utf-8") as handle:
            handle.write('{"main": "forever", "x": true, "y": [1]}')
        self.assertIsNone(PauseControl(directory).paused_until("main", time.time()))


def fake_proc(root: str, pid: int, comm: str = "beldexd", start_ticks: int = 5000, uptime: float = 1000.0, threads: int = 1) -> None:
    os.makedirs(os.path.join(root, str(pid), "task"), exist_ok=True)
    stat_line = "%d (%s) S 1 1 1 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 %d 0 %d 1000 100 18446744073709551615" % (pid, comm, threads, start_ticks)
    with open(os.path.join(root, str(pid), "stat"), "w", encoding="utf-8") as handle:
        handle.write(stat_line + "\n")
    with open(os.path.join(root, str(pid), "comm"), "w", encoding="utf-8") as handle:
        handle.write(comm + "\n")
    with open(os.path.join(root, "uptime"), "w", encoding="utf-8") as handle:
        handle.write("%.2f 9999.00\n" % uptime)
    for index in range(threads):
        task = os.path.join(root, str(pid), "task", str(pid + index))
        os.makedirs(task, exist_ok=True)
        with open(os.path.join(task, "stat"), "w", encoding="utf-8") as handle:
            handle.write("%d (%s) %s 1 1 1 0 -1 0 0 0 0 0 %d 2 0 0 20 0 1 0 1 0 0 0\n" % (pid + index, comm, "R" if index == 0 else "S", index))
        with open(os.path.join(task, "comm"), "w", encoding="utf-8") as handle:
            handle.write("worker-%d\n" % index)
        with open(os.path.join(task, "status"), "w", encoding="utf-8") as handle:
            handle.write("Name:\tx\nvoluntary_ctxt_switches:\t%d\nnonvoluntary_ctxt_switches:\t1\n" % (10 + index))


class ScriptedSystemctl:
    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: List[List[str]] = []

    def __call__(self, argv: Sequence[str], timeout: float) -> CommandResult:
        self.calls.append(list(argv))
        return CommandResult(list(argv), self.returncode, self.stdout, "boom" if self.returncode else "", 0.01)


class Processes(TempDirMixin, unittest.TestCase):
    def node(self, text: str = ""):
        path = write_config(self.tmp)
        if text:
            with open(path, encoding="utf-8") as handle:
                content = handle.read().replace("unit = beldex-node.service", text)
            write_config(self.tmp, text=content)
        return load_config(path).nodes[0]

    def test_age_comes_from_kernel_counters(self) -> None:
        root = os.path.join(self.tmp, "proc")
        fake_proc(root, 300, start_ticks=5000, uptime=1000.0)
        ticks = os.sysconf("SC_CLK_TCK")
        self.assertAlmostEqual(process_age(300, root) or 0, 1000.0 - 5000 / ticks, places=3)
        self.assertIsNone(process_age(301, root))

    def test_a_process_name_with_spaces_and_brackets_does_not_confuse_the_parser(self) -> None:
        root = os.path.join(self.tmp, "proc")
        fake_proc(root, 300, comm="evil) R 1 (x", start_ticks=7000, uptime=1000.0)
        ticks = os.sysconf("SC_CLK_TCK")
        self.assertAlmostEqual(process_age(300, root) or 0, 1000.0 - 7000 / ticks, places=3)

    def test_the_real_proc_gives_a_sane_age_for_this_process(self) -> None:
        age = process_age(os.getpid())
        self.assertIsNotNone(age)
        self.assertTrue(0 <= (age or -1) < 86400 * 30)

    def test_systemd_states(self) -> None:
        root = os.path.join(self.tmp, "proc")
        fake_proc(root, 4242)
        cases = [
            ("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\nNRestarts=3\n", RUNNING, "active (running)"),
            ("LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nNRestarts=0\n", NOT_RUNNING, "inactive (dead)"),
            ("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\nNRestarts=5\n", NOT_RUNNING, "failed (failed)"),
            ("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=9999\nNRestarts=0\n", NOT_RUNNING, "active (running)"),
            ("LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n", UNKNOWN, "systemd has no unit called beldex-node.service"),
        ]
        for stdout, expected, detail in cases:
            with self.subTest(detail=detail):
                runner = ScriptedSystemctl(stdout)
                info = ProcessInspector(self.node(), runner, root).inspect()
                self.assertEqual((info.state, info.detail), (expected, detail))
                self.assertEqual(runner.calls[0][-2:], ["--", "beldex-node.service"], "'--' keeps the unit name from being read as an option")
        self.assertEqual(ProcessInspector(self.node(), ScriptedSystemctl(cases[0][0]), root).inspect().restarts, 3)

    def test_a_user_session_service_is_asked_about_with_systemctl_user(self) -> None:
        root = os.path.join(self.tmp, "proc")
        fake_proc(root, 4242)
        runner = ScriptedSystemctl("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\nNRestarts=0\n")
        node = self.node("unit = beldex-node.service\nsystemd_scope = user")
        self.assertEqual(ProcessInspector(node, runner, root).inspect().state, RUNNING)
        self.assertEqual(runner.calls[0][:3], ["systemctl", "--user", "show"])
        self.assertEqual(node.restart_command, ("systemctl", "--user", "--no-ask-password", "restart", "--", "beldex-node.service"))
        self.assertEqual(node.log_hint, "journalctl --user-unit beldex-node.service -n 50")
        self.assertEqual(self.node().log_hint, "journalctl -u beldex-node.service -n 50")

    def test_a_failing_systemctl_means_unknown_not_stopped(self) -> None:
        info = ProcessInspector(self.node(), ScriptedSystemctl(returncode=1), os.path.join(self.tmp, "proc")).inspect()
        self.assertEqual(info.state, UNKNOWN)

    def test_pid_file_mode(self) -> None:
        root = os.path.join(self.tmp, "proc")
        pid_file = os.path.join(self.tmp, "beldexd.pid")
        node = self.node("pid_file = %s\nprocess_name = beldexd" % pid_file)
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, NOT_RUNNING)
        with open(pid_file, "w", encoding="utf-8") as handle:
            handle.write("300\n")
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, NOT_RUNNING)
        fake_proc(root, 300, comm="beldexd")
        info = ProcessInspector(node, proc_root=root).inspect()
        self.assertEqual((info.state, info.pid), (RUNNING, 300))
        fake_proc(root, 300, comm="python3")  # the pid was reused by something else
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, NOT_RUNNING)
        with open(pid_file, "w", encoding="utf-8") as handle:
            handle.write("not a number\n")
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, UNKNOWN)

    def test_name_mode_refuses_to_guess_between_two_instances(self) -> None:
        root = os.path.join(self.tmp, "proc")
        node = self.node("process_name = beldexd")
        os.makedirs(root)
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, NOT_RUNNING)
        fake_proc(root, 300)
        self.assertEqual(ProcessInspector(node, proc_root=root).inspect().state, RUNNING)
        fake_proc(root, 400)
        info = ProcessInspector(node, proc_root=root).inspect()
        self.assertEqual(info.state, UNKNOWN)
        self.assertIn("2 processes are named beldexd", info.detail)

    def test_thread_samples(self) -> None:
        root = os.path.join(self.tmp, "proc")
        fake_proc(root, 300, threads=4)
        samples = sample_threads(300, root)
        self.assertEqual([s.state for s in samples], ["R", "S", "S", "S"])
        self.assertEqual([s.name for s in samples], ["worker-0", "worker-1", "worker-2", "worker-3"])
        self.assertEqual(samples[2].cpu_ticks, 4)
        self.assertEqual(samples[2].voluntary_switches, 12)
        self.assertEqual(sample_threads(999, root), [])
        own = sample_threads(os.getpid())
        self.assertGreaterEqual(len(own), 1)


class JsonSafety(unittest.TestCase):
    def test_everything_stored_is_plain_json(self) -> None:
        store = StateStore("")
        store.put_node("main", {"a": [1, 2], "b": {"c": None}})
        json.dumps(store.get_node("main"))


if __name__ == "__main__":
    unittest.main()
