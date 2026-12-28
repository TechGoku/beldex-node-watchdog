"""Evidence capture: save what a frozen daemon looks like before it is restarted.

A restart destroys the only evidence of *why* the daemon hung. This module
writes a small bundle first (thread states sampled twice, kernel view of the
process, the last journal lines and, if enabled, gdb backtraces), which is
what a developer needs to find the deadlock.

Bundles stay on this machine. They are never attached to an alert, because the
journal lines in them can contain addresses and peers.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import time
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__
from .config import DiagnosticsConfig, NodeConfig
from .process import ThreadSample, sample_threads
from .util import CommandResult, atomic_write_text, clean_text, ensure_private_dir, resolve_executable, run_command

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 2 * 1024 * 1024
_PROC_FILES = ("status", "stat", "limits", "sched", "io", "oom_score", "cmdline")

Runner = Callable[[Sequence[str], float], CommandResult]


def _read_bytes(path: str, limit: int = MAX_FILE_BYTES) -> Optional[bytes]:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit)
    except OSError:
        return None


def summarise_threads(first: List[ThreadSample], second: List[ThreadSample], interval: float) -> Dict[str, Any]:
    """Compare two thread snapshots: which threads did any work in between?"""
    before = {sample.tid: sample for sample in first}
    states = Counter(sample.state for sample in second)
    progressing = []
    for sample in second:
        earlier = before.get(sample.tid)
        if earlier is None:
            continue
        cpu_delta = sample.cpu_ticks - earlier.cpu_ticks
        switch_delta = 0
        if sample.voluntary_switches is not None and earlier.voluntary_switches is not None:
            switch_delta += sample.voluntary_switches - earlier.voluntary_switches
        if sample.involuntary_switches is not None and earlier.involuntary_switches is not None:
            switch_delta += sample.involuntary_switches - earlier.involuntary_switches
        if cpu_delta > 0 or switch_delta > 0:
            progressing.append({"tid": sample.tid, "name": sample.name, "cpu_ticks": cpu_delta, "context_switches": switch_delta})
    return {
        "threads": len(second),
        "states": dict(states),
        "sample_interval_seconds": interval,
        "threads_that_ran_between_samples": progressing,
        "all_threads_idle": bool(second) and not progressing,
    }


def describe_threads(summary: Dict[str, Any]) -> str:
    """One line for the event log, e.g. '32 threads: 31 sleeping, 1 running; 1 made progress'."""
    names = {"S": "sleeping", "R": "running", "D": "blocked on disk", "Z": "zombie", "T": "stopped", "I": "idle"}
    states = summary.get("states") or {}
    if not states:
        return "thread states could not be read"
    parts = ["%d %s" % (count, names.get(state, state)) for state, count in sorted(states.items(), key=lambda kv: -kv[1])]
    moved = len(summary.get("threads_that_ran_between_samples") or [])
    return "%d threads: %s; %d made progress in %gs" % (
        summary.get("threads", 0), ", ".join(parts), moved, summary.get("sample_interval_seconds", 0),
    )


class DiagnosticsCollector:
    def __init__(
        self,
        config: DiagnosticsConfig,
        state_dir: str,
        runner: Runner = run_command,
        proc_root: str = "/proc",
        sample_interval: float = 3.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.base_dir = os.path.join(state_dir, "diagnostics")
        self.runner = runner
        self.proc_root = proc_root
        self.sample_interval = sample_interval
        self.sleep = sleep

    def capture(self, node: NodeConfig, pid: Optional[int], context: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Write a bundle and return {'path': ..., 'threads': {...}}, or None if disabled or failed."""
        if not self.config.enabled:
            return None
        try:
            return self._capture(node, pid, context)
        except Exception:
            log.exception("Diagnostics capture failed for node %s (the restart will go ahead anyway)", node.name)
            return None

    def _capture(self, node: NodeConfig, pid: Optional[int], context: Dict[str, Any]) -> Dict[str, Any]:
        ensure_private_dir(self.base_dir)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        bundle = os.path.join(self.base_dir, "%s-%s" % (node.name, stamp))
        suffix = 1
        while os.path.exists(bundle):
            suffix += 1
            bundle = os.path.join(self.base_dir, "%s-%s-%d" % (node.name, stamp, suffix))
        os.mkdir(bundle, 0o700)

        summary: Dict[str, Any] = {
            "watchdog_version": __version__,
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "node": node.name,
            "unit": node.unit,
            "pid": pid,
            "kernel": platform.release(),
            "machine": platform.machine(),
            "context": context,
            "files": [],
            "notes": [],
        }

        thread_summary: Dict[str, Any] = {}
        if pid:
            first = sample_threads(pid, self.proc_root)
            self.sleep(self.sample_interval)
            second = sample_threads(pid, self.proc_root)
            thread_summary = summarise_threads(first, second, self.sample_interval)
            summary["thread_summary"] = thread_summary
            self._write(bundle, "threads.tsv", self._threads_table(second), summary)
            for name in _PROC_FILES:
                data = _read_bytes("%s/%d/%s" % (self.proc_root, pid, name))
                if data is not None:
                    self._write(bundle, "proc_%s.txt" % name, data.replace(b"\x00", b" ").decode("utf-8", "replace"), summary)
            stacks = self._kernel_stacks(pid, second)
            if stacks:
                self._write(bundle, "kernel_stacks.txt", stacks, summary)
            else:
                summary["notes"].append("kernel stacks not captured (needs root)")
        else:
            summary["notes"].append("no process id was known, so per-thread data was not captured")

        for name in ("loadavg", "meminfo", "pressure/io", "pressure/memory", "pressure/cpu"):
            data = _read_bytes("%s/%s" % (self.proc_root, name), 64 * 1024)
            if data is not None:
                self._write(bundle, "system_%s.txt" % name.replace("/", "_"), data.decode("utf-8", "replace"), summary)

        if node.unit and self.config.journal_lines > 0:
            scope = ["--user", "--user-unit", node.unit] if node.systemd_scope == "user" else ["--unit", node.unit]
            result = self.runner(
                ["journalctl", "--no-pager", "--output=short-iso", "--lines=%d" % self.config.journal_lines] + scope,
                30.0,
            )
            if result.ok and result.stdout.strip():
                self._write(bundle, "journal_tail.txt", result.stdout, summary)
            else:
                summary["notes"].append("journal not captured (%s)" % (result.describe_failure() if not result.ok else "no lines; is this user in the systemd-journal group?"))

        if pid and self.config.capture_gdb:
            if resolve_executable("gdb") is None:
                summary["notes"].append("gdb backtraces not captured (gdb is not installed)")
            else:
                result = self.runner(
                    ["gdb", "--batch", "--nx", "-p", str(pid), "-ex", "set pagination off", "-ex", "thread apply all bt"],
                    180.0,
                )
                if result.stdout.strip():
                    self._write(bundle, "gdb_backtraces.txt", result.stdout, summary)
                if not result.ok:
                    summary["notes"].append("gdb did not finish cleanly (%s)" % result.describe_failure())

        atomic_write_text(os.path.join(bundle, "summary.json"), json.dumps(summary, indent=2, sort_keys=True))
        self._prune()
        return {"path": bundle, "threads": thread_summary}

    def _write(self, bundle: str, name: str, text: str, summary: Dict[str, Any]) -> None:
        data = text.encode("utf-8", "replace")[:MAX_FILE_BYTES]
        fd = os.open(os.path.join(bundle, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        summary["files"].append(name)

    @staticmethod
    def _threads_table(samples: List[ThreadSample]) -> str:
        rows = ["tid\tname\tstate\tcpu_ticks\tvoluntary_switches\tinvoluntary_switches\twait_channel\tsyscall"]
        for s in samples:
            rows.append(
                "%d\t%s\t%s\t%d\t%s\t%s\t%s\t%s"
                % (
                    s.tid, s.name, s.state, s.cpu_ticks,
                    "" if s.voluntary_switches is None else s.voluntary_switches,
                    "" if s.involuntary_switches is None else s.involuntary_switches,
                    s.wait_channel, s.syscall,
                )
            )
        return "\n".join(rows) + "\n"

    def _kernel_stacks(self, pid: int, samples: List[ThreadSample]) -> str:
        parts: List[str] = []
        for sample in samples:
            data = _read_bytes("%s/%d/task/%d/stack" % (self.proc_root, pid, sample.tid), 16 * 1024)
            if data:
                parts.append("--- thread %d (%s)\n%s" % (sample.tid, sample.name, data.decode("utf-8", "replace")))
        return "\n".join(parts)

    def _prune(self) -> None:
        """Keep only the newest bundles so diagnostics can never fill the disk."""
        try:
            entries = sorted(
                (entry for entry in os.scandir(self.base_dir) if entry.is_dir(follow_symlinks=False)),
                key=lambda entry: entry.stat(follow_symlinks=False).st_mtime,
            )
        except OSError:
            return
        for entry in entries[: max(0, len(entries) - self.config.keep)]:
            shutil.rmtree(entry.path, ignore_errors=True)
            log.info("Removed old diagnostics bundle %s", clean_text(entry.name, 80))
