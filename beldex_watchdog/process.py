"""Find out whether the daemon process is alive, and how long it has been running.

A wedged beldexd looks perfectly healthy to systemd ("active (running)"), so
process state alone proves nothing. It matters in combination with the RPC
probe: *alive but silent* is a hang, *not running* is an ordinary stop or crash.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence

from .config import NodeConfig
from .util import CommandResult, clean_text, run_command

RUNNING = "running"
NOT_RUNNING = "not_running"
UNKNOWN = "unknown"

Runner = Callable[[Sequence[str], float], CommandResult]


@dataclass
class ProcessInfo:
    state: str
    pid: Optional[int] = None
    age: Optional[float] = None  # seconds since the process started
    detail: str = ""
    restarts: Optional[int] = None  # systemd's own restart counter, if known

    def to_public(self) -> Dict[str, object]:
        return {"state": self.state, "pid": self.pid, "age": self.age, "detail": self.detail, "restarts": self.restarts}


def _read(path: str, limit: int = 65536) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return None


def _stat_fields(pid: int, task: Optional[int] = None, proc_root: str = "/proc") -> Optional[List[str]]:
    """Fields of /proc/<pid>/stat *after* the command name.

    The command name sits in parentheses and may itself contain spaces or ')',
    so the only safe split point is the last ')'.
    """
    path = "%s/%d/stat" % (proc_root, pid) if task is None else "%s/%d/task/%d/stat" % (proc_root, pid, task)
    text = _read(path)
    if not text:
        return None
    end = text.rfind(")")
    if end < 0:
        return None
    return text[end + 1:].split()


def process_age(pid: int, proc_root: str = "/proc") -> Optional[float]:
    """Seconds since the process started, from kernel counters (immune to clock changes)."""
    fields = _stat_fields(pid, proc_root=proc_root)
    uptime_text = _read("%s/uptime" % proc_root)
    if not fields or len(fields) < 20 or not uptime_text:
        return None
    try:
        start_ticks = int(fields[19])  # field 22 of the full line: starttime
        uptime = float(uptime_text.split()[0])
        ticks_per_second = os.sysconf("SC_CLK_TCK")
    except (ValueError, IndexError, OSError):
        return None
    return max(0.0, uptime - start_ticks / float(ticks_per_second))


def pid_alive(pid: int, proc_root: str = "/proc") -> bool:
    return pid > 0 and os.path.isdir("%s/%d" % (proc_root, pid))


def process_name_of(pid: int, proc_root: str = "/proc") -> str:
    return (_read("%s/%d/comm" % (proc_root, pid), 64) or "").strip()


class ProcessInspector:
    """Reports the state of one node's daemon process."""

    def __init__(self, node: NodeConfig, runner: Runner = run_command, proc_root: str = "/proc") -> None:
        self.node = node
        self.runner = runner
        self.proc_root = proc_root

    def inspect(self) -> ProcessInfo:
        mode = self.node.process_mode
        if mode == "systemd":
            return self._inspect_systemd()
        if mode == "pidfile":
            return self._inspect_pidfile()
        if mode == "name":
            return self._inspect_name()
        return ProcessInfo(UNKNOWN, detail="process checks are turned off for this node")

    def _with_age(self, pid: int, detail: str, restarts: Optional[int] = None) -> ProcessInfo:
        return ProcessInfo(RUNNING, pid, process_age(pid, self.proc_root), detail, restarts)

    def _inspect_systemd(self) -> ProcessInfo:
        result = self.runner(
            list(self.node.systemctl) + ["show", "--property=LoadState,ActiveState,SubState,MainPID,NRestarts", "--", self.node.unit],
            10.0,
        )
        if not result.ok:
            return ProcessInfo(UNKNOWN, detail="systemctl failed: %s" % result.describe_failure())
        props: Dict[str, str] = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                props[key.strip()] = value.strip()
        if props.get("LoadState") == "not-found":
            return ProcessInfo(UNKNOWN, detail="systemd has no unit called %s" % self.node.unit)
        active = clean_text(props.get("ActiveState", "unknown"), 24)
        sub = clean_text(props.get("SubState", ""), 24)
        detail = "%s (%s)" % (active, sub) if sub else active
        try:
            pid = int(props.get("MainPID", "0"))
        except ValueError:
            pid = 0
        try:
            restarts: Optional[int] = int(props.get("NRestarts", ""))
        except ValueError:
            restarts = None
        if pid > 0 and pid_alive(pid, self.proc_root):
            return self._with_age(pid, detail, restarts)
        return ProcessInfo(NOT_RUNNING, detail=detail, restarts=restarts)

    def _inspect_pidfile(self) -> ProcessInfo:
        text = _read(self.node.pid_file, 64)
        if text is None:
            return ProcessInfo(NOT_RUNNING, detail="no pid file at %s" % self.node.pid_file)
        try:
            pid = int(text.strip())
        except ValueError:
            return ProcessInfo(UNKNOWN, detail="pid file does not contain a number")
        if not pid_alive(pid, self.proc_root):
            return ProcessInfo(NOT_RUNNING, detail="pid %d from the pid file is not running" % pid)
        expected = self.node.process_name
        if expected and process_name_of(pid, self.proc_root) != expected:
            # The pid was recycled by an unrelated program after the daemon died.
            return ProcessInfo(NOT_RUNNING, detail="pid %d now belongs to another program" % pid)
        return self._with_age(pid, "running")

    def _inspect_name(self) -> ProcessInfo:
        matches: List[int] = []
        try:
            entries = os.listdir(self.proc_root)
        except OSError:
            return ProcessInfo(UNKNOWN, detail="cannot read %s" % self.proc_root)
        for entry in entries:
            if entry.isdigit() and process_name_of(int(entry), self.proc_root) == self.node.process_name:
                matches.append(int(entry))
        if not matches:
            return ProcessInfo(NOT_RUNNING, detail="no process named %s" % self.node.process_name)
        if len(matches) > 1:
            return ProcessInfo(
                UNKNOWN,
                detail="%d processes are named %s; set 'unit' or 'pid_file' to say which one this node is"
                % (len(matches), self.node.process_name),
            )
        return self._with_age(matches[0], "running")


@dataclass
class ThreadSample:
    tid: int
    name: str
    state: str
    cpu_ticks: int
    voluntary_switches: Optional[int]
    involuntary_switches: Optional[int]
    wait_channel: str
    syscall: str


def sample_threads(pid: int, proc_root: str = "/proc", limit: int = 4096) -> List[ThreadSample]:
    """One snapshot of every thread: name, state, CPU time and what it waits on.

    Thread name, state and CPU time are readable by any user. The wait channel
    and current system call need extra privileges and are left empty without them.
    """
    samples: List[ThreadSample] = []
    task_dir = "%s/%d/task" % (proc_root, pid)
    try:
        tids = sorted(int(entry) for entry in os.listdir(task_dir) if entry.isdigit())
    except OSError:
        return samples
    for tid in tids[:limit]:
        fields = _stat_fields(pid, tid, proc_root)
        if not fields or len(fields) < 13:
            continue
        try:
            cpu_ticks = int(fields[11]) + int(fields[12])  # utime + stime
        except ValueError:
            cpu_ticks = 0
        voluntary = involuntary = None
        status = _read("%s/%d/status" % (task_dir, tid)) or ""
        for line in status.splitlines():
            if line.startswith("voluntary_ctxt_switches:"):
                voluntary = _to_int(line.split(":", 1)[1])
            elif line.startswith("nonvoluntary_ctxt_switches:"):
                involuntary = _to_int(line.split(":", 1)[1])
        syscall = (_read("%s/%d/syscall" % (task_dir, tid), 256) or "").split(" ", 1)[0].strip()
        samples.append(
            ThreadSample(
                tid=tid,
                name=clean_text((_read("%s/%d/comm" % (task_dir, tid), 64) or "").strip(), 32),
                state=fields[0][:1],
                cpu_ticks=cpu_ticks,
                voluntary_switches=voluntary,
                involuntary_switches=involuntary,
                wait_channel=clean_text((_read("%s/%d/wchan" % (task_dir, tid), 128) or "").strip(), 64),
                syscall=clean_text(syscall, 16),
            )
        )
    return samples


def _to_int(text: str) -> Optional[int]:
    try:
        return int(text.strip())
    except ValueError:
        return None
