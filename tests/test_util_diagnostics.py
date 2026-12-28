"""Helpers (parsing, safe command execution) and the evidence capture."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
import unittest

from beldex_watchdog.config import DiagnosticsConfig, load_config
from beldex_watchdog.diagnostics import DiagnosticsCollector, describe_threads, summarise_threads
from beldex_watchdog.process import ThreadSample
from beldex_watchdog.util import (
    atomic_write_text, clean_text, ensure_private_dir, fmt_bytes, fmt_duration, parse_bool, parse_duration, parse_size,
    resolve_executable, run_command,
)

from .helpers import TempDirMixin, write_config


class Parsing(unittest.TestCase):
    def test_durations(self) -> None:
        for text, seconds in (("30", 30), ("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400), ("1500ms", 1.5), (" 10 M ", 600)):
            self.assertEqual(parse_duration(text), seconds, text)
        for bad in ("", "soon", "-5s", "5 minutes", "1w"):
            with self.assertRaises(ValueError):
                parse_duration(bad)

    def test_sizes_and_booleans(self) -> None:
        self.assertEqual(parse_size("10G"), 10 * 1024**3)
        self.assertEqual(parse_size("500M"), 500 * 1024**2)
        self.assertEqual(parse_size("3GiB"), 3 * 1024**3)
        self.assertEqual(parse_size("1024"), 1024)
        with self.assertRaises(ValueError):
            parse_size("lots")
        self.assertTrue(parse_bool("Yes"))
        self.assertFalse(parse_bool("off"))
        with self.assertRaises(ValueError):
            parse_bool("maybe")

    def test_formatting(self) -> None:
        self.assertEqual([fmt_duration(s) for s in (0, 59, 60, 190, 3600, 7500, 86400, 1458000)], ["0s", "59s", "1m", "3m 10s", "1h", "2h 5m", "1d", "16d 21h"])
        self.assertEqual(fmt_duration(None), "unknown")
        self.assertEqual(fmt_duration(-5), "0s")
        self.assertEqual(fmt_bytes(44 * 1024**3), "44.0 GiB")
        self.assertEqual(fmt_bytes(512), "512 B")

    def test_untrusted_text_is_made_safe(self) -> None:
        self.assertEqual(clean_text("ok\nFAKE: line\r\n"), "ok FAKE: line")
        self.assertNotIn("\x1b", clean_text("\x1b[2J\x1b[31mred\x07"))
        self.assertEqual(clean_text("a\u2028b\x9bc"), "a b c")
        self.assertEqual(len(clean_text("x" * 1000, 50)), 50)
        self.assertEqual(clean_text(12345), "12345")


class Commands(TempDirMixin, unittest.TestCase):
    def test_commands_run_without_a_shell(self) -> None:
        result = run_command(["/bin/echo", "$HOME; echo injected"], 5.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.stdout.strip(), "$HOME; echo injected")

    def test_the_environment_is_minimal(self) -> None:
        os.environ["BW_TEST_SECRET"] = "do-not-leak"
        self.addCleanup(os.environ.pop, "BW_TEST_SECRET", None)
        result = run_command(["/usr/bin/env"], 5.0)
        self.assertNotIn("do-not-leak", result.stdout)
        self.assertIn("PATH=/usr/sbin:/usr/bin", result.stdout)

    def test_only_the_session_variables_systemctl_needs_are_passed_on(self) -> None:
        saved = {name: os.environ.get(name) for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "LD_PRELOAD", "PYTHONPATH")}
        os.environ.update({"XDG_RUNTIME_DIR": "/run/user/4242", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/4242/bus",
                           "LD_PRELOAD": "/tmp/evil.so", "PYTHONPATH": "/tmp/evil"})
        try:
            output = run_command(["/usr/bin/env"], 5.0).stdout
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertIn("XDG_RUNTIME_DIR=/run/user/4242", output)
        self.assertIn("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/4242/bus", output)
        self.assertNotIn("LD_PRELOAD", output)
        self.assertNotIn("PYTHONPATH", output)

    def test_a_command_that_runs_too_long_is_killed(self) -> None:
        started = time.monotonic()
        result = run_command(["/bin/sh", "-c", "sleep 30"], 0.3)
        self.assertTrue(result.timed_out)
        self.assertFalse(result.ok)
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertIn("timed out", result.describe_failure())

    def test_failures_are_described(self) -> None:
        result = run_command(["/bin/sh", "-c", "echo nope >&2; exit 3"], 5.0)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.describe_failure(), "exit code 3: nope")
        missing = run_command(["definitely-not-a-real-program"], 5.0)
        self.assertIn("command not found", missing.describe_failure())
        self.assertFalse(run_command([], 5.0).ok)

    def test_programs_are_found_only_in_system_directories(self) -> None:
        planted = os.path.join(self.tmp, "systemctl")
        with open(planted, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\necho hijacked\n")
        os.chmod(planted, 0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = self.tmp + os.pathsep + old_path
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        self.assertNotEqual(resolve_executable("systemctl"), planted, "a program planted earlier in $PATH must not be picked up")
        self.assertIsNone(resolve_executable("./systemctl"))
        self.assertIsNone(resolve_executable("bin/sh"))
        self.assertEqual(resolve_executable("/bin/sh"), "/bin/sh")
        self.assertIsNone(resolve_executable("/no/such/file"))

    def test_atomic_write_and_private_directories(self) -> None:
        path = os.path.join(self.tmp, "file.json")
        atomic_write_text(path, "one")
        atomic_write_text(path, "two")
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "two")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual([name for name in os.listdir(self.tmp) if name.startswith(".tmp-")], [])
        private = os.path.join(self.tmp, "a", "b")
        ensure_private_dir(private)
        self.assertEqual(stat.S_IMODE(os.stat(private).st_mode), 0o700)


def sample(tid: int, state: str = "S", cpu: int = 0, voluntary: int = 0) -> ThreadSample:
    return ThreadSample(tid, "t%d" % tid, state, cpu, voluntary, 0, "futex_wait_queue", "202")


class Evidence(TempDirMixin, unittest.TestCase):
    def collector(self, **kwargs) -> DiagnosticsCollector:
        config = DiagnosticsConfig(enabled=kwargs.pop("enabled", True), keep=kwargs.pop("keep", 10), capture_gdb=False, journal_lines=0)
        return DiagnosticsCollector(config, self.tmp, sample_interval=0.05, **kwargs)

    def node(self):
        return load_config(write_config(self.tmp)).nodes[0]

    def test_a_frozen_process_shows_no_thread_making_progress(self) -> None:
        before = [sample(1, cpu=10, voluntary=5), sample(2, cpu=3, voluntary=9)]
        summary = summarise_threads(before, [sample(1, cpu=10, voluntary=5), sample(2, cpu=3, voluntary=9)], 3.0)
        self.assertTrue(summary["all_threads_idle"])
        self.assertEqual(describe_threads(summary), "2 threads: 2 sleeping; 0 made progress in 3s")
        summary = summarise_threads(before, [sample(1, "R", cpu=40, voluntary=5), sample(2, cpu=3, voluntary=9)], 3.0)
        self.assertFalse(summary["all_threads_idle"])
        self.assertEqual(summary["threads_that_ran_between_samples"][0]["tid"], 1)
        self.assertEqual(describe_threads({}), "thread states could not be read")

    def test_a_bundle_is_written_privately_for_a_real_process(self) -> None:
        result = self.collector().capture(self.node(), os.getpid(), {"reason": "wedge"})
        assert result is not None
        bundle = result["path"]
        self.assertEqual(stat.S_IMODE(os.stat(bundle).st_mode), 0o700)
        names = set(os.listdir(bundle))
        self.assertTrue({"summary.json", "threads.tsv", "proc_status.txt", "proc_stat.txt"} <= names, names)
        self.assertNotIn("proc_environ.txt", names, "the environment can hold secrets and is never captured")
        for name in names:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(bundle, name)).st_mode), 0o600, name)
        with open(os.path.join(bundle, "summary.json"), encoding="utf-8") as handle:
            summary = json.load(handle)
        self.assertEqual(summary["pid"], os.getpid())
        self.assertEqual(summary["context"], {"reason": "wedge"})
        self.assertGreaterEqual(summary["thread_summary"]["threads"], 1)
        with open(os.path.join(bundle, "threads.tsv"), encoding="utf-8") as handle:
            self.assertTrue(handle.readline().startswith("tid\tname\tstate"))

    def test_old_bundles_are_removed(self) -> None:
        collector = self.collector(keep=2)
        base = os.path.join(self.tmp, "diagnostics")
        os.makedirs(base, mode=0o700)
        for index in range(5):  # five bundles left over from earlier incidents
            old = os.path.join(base, "main-2026010%dT000000Z" % (index + 1))
            os.mkdir(old)
            os.utime(old, (1_000_000 + index, 1_000_000 + index))
        result = collector.capture(self.node(), os.getpid(), {})
        assert result is not None
        remaining = sorted(os.listdir(base))
        self.assertEqual(len(remaining), 2, "only the newest bundles are kept, so evidence can never fill the disk")
        self.assertIn(os.path.basename(result["path"]), remaining)
        self.assertIn("main-20260105T000000Z", remaining)

    def test_it_can_be_switched_off_and_never_raises(self) -> None:
        self.assertIsNone(self.collector(enabled=False).capture(self.node(), os.getpid(), {}))

        def broken(_seconds: float) -> None:
            raise RuntimeError("boom")

        self.assertIsNone(self.collector(sleep=broken).capture(self.node(), os.getpid(), {}), "a failed capture must not stop the restart")

    def test_no_pid_still_gives_a_bundle(self) -> None:
        result = self.collector().capture(self.node(), None, {"reason": "wedge"})
        assert result is not None
        with open(os.path.join(result["path"], "summary.json"), encoding="utf-8") as handle:
            self.assertIn("no process id was known", " ".join(json.load(handle)["notes"]))


if __name__ == "__main__":
    unittest.main()
