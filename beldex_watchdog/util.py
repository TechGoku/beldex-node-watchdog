"""Small shared helpers: parsing, formatting, safe subprocess execution, atomic writes.

Everything here uses only the Python standard library.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import List, Optional, Sequence

# Commands are resolved against this fixed search path, never the inherited
# $PATH, so a polluted environment cannot swap in a different "systemctl".
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?\s*$", re.IGNORECASE)
_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(?:i?b)?\s*$", re.IGNORECASE)
_SIZE_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}

# C0/C1 control characters (includes ESC, so terminal escape sequences are
# neutralised) and the Unicode line/paragraph separators.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


class Clock:
    """Wall and monotonic time behind one object so tests can replace both."""

    def time(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()


def parse_duration(text: str) -> float:
    """Parse '30', '30s', '5m', '2h', '1d' or '250ms' into seconds."""
    match = _DURATION_RE.match(str(text))
    if not match:
        raise ValueError("expected a duration such as 30s, 5m or 2h, got %r" % (text,))
    unit = (match.group(2) or "s").lower()
    return float(match.group(1)) * _DURATION_UNITS[unit]


def parse_size(text: str) -> int:
    """Parse '500M', '10G', '3GiB' or a plain byte count into bytes."""
    match = _SIZE_RE.match(str(text))
    if not match:
        raise ValueError("expected a size such as 500M or 10G, got %r" % (text,))
    return int(float(match.group(1)) * _SIZE_UNITS[match.group(2).lower()])


def parse_bool(text: str) -> bool:
    value = str(text).strip().lower()
    if value in ("1", "yes", "true", "on", "y"):
        return True
    if value in ("0", "no", "false", "off", "n"):
        return False
    raise ValueError("expected yes or no, got %r" % (text,))


def fmt_duration(seconds: Optional[float]) -> str:
    """Human duration with at most two units: '45s', '3m 10s', '2h 5m', '16d 21h'."""
    if seconds is None:
        return "unknown"
    total = int(max(0.0, seconds))
    if total < 60:
        return "%ds" % total
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return "%dm %ds" % (minutes, secs) if secs else "%dm" % minutes
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return "%dh %dm" % (hours, minutes) if minutes else "%dh" % hours
    days, hours = divmod(hours, 24)
    return "%dd %dh" % (days, hours) if hours else "%dd" % days


def fmt_bytes(count: Optional[float]) -> str:
    if count is None:
        return "unknown"
    value = float(max(0.0, count))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return "%d B" % value
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f TiB" % value


def fmt_int(value: Optional[int]) -> str:
    if value is None:
        return "unknown"
    return "{:,}".format(int(value))


def fmt_utc(ts: Optional[float]) -> str:
    if not ts:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def clean_text(value: object, max_len: int = 200) -> str:
    """Make text from an untrusted source safe to log, print or put in an alert.

    Control characters (including newlines and terminal escapes) become spaces
    and the result is truncated, so a hostile RPC reply cannot forge log lines,
    drive the terminal or flood an alert.
    """
    text = value if isinstance(value, str) else repr(value)
    text = _CONTROL_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


def resolve_executable(name: str) -> Optional[str]:
    """Return an absolute path for `name`, searching only SAFE_PATH."""
    if os.path.isabs(name):
        return name if os.path.isfile(name) and os.access(name, os.X_OK) else None
    if os.sep in name:
        return None  # relative paths with directories are ambiguous: refuse
    return shutil.which(name, path=SAFE_PATH)


@dataclass
class CommandResult:
    argv: List[str]
    returncode: Optional[int]
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.error

    def describe_failure(self) -> str:
        if self.error:
            return self.error
        if self.timed_out:
            return "timed out after %s" % fmt_duration(self.duration)
        tail = clean_text(self.stderr or self.stdout, 300)
        return "exit code %s%s" % (self.returncode, (": " + tail) if tail else "")


def run_command(
    argv: Sequence[str],
    timeout: float,
    max_output: int = 256 * 1024,
) -> CommandResult:
    """Run a command without a shell, with a hard timeout and a minimal environment."""
    args = list(argv)
    started = time.monotonic()
    if not args:
        return CommandResult(args, None, "", "", 0.0, error="empty command")
    executable = resolve_executable(args[0])
    if executable is None:
        return CommandResult(args, None, "", "", 0.0, error="command not found: %s" % clean_text(args[0], 80))
    env = {"PATH": SAFE_PATH, "LANG": "C", "LC_ALL": "C"}
    # The two variables `systemctl --user` needs to find the user's systemd
    # session. Nothing else is inherited from the watchdog's own environment.
    for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    try:
        proc = subprocess.Popen(  # noqa: S603 - argv list, shell=False, fixed PATH
            [executable] + args[1:],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        return CommandResult(args, None, "", "", time.monotonic() - started, error="could not start: %s" % clean_text(exc.strerror or str(exc), 120))
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc)
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
    return CommandResult(
        argv=args,
        returncode=proc.returncode,
        stdout=out[:max_output].decode("utf-8", "replace"),
        stderr=err[:max_output].decode("utf-8", "replace"),
        duration=time.monotonic() - started,
        timed_out=timed_out,
    )


def _kill_group(proc: "subprocess.Popen[bytes]") -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    """Write a file so readers see either the old or the new content, never half."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass  # directory fsync is best effort


def atomic_write_text(path: str, text: str, mode: int = 0o600) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode)


def ensure_private_dir(path: str) -> None:
    """Create `path` as 0700 if missing and refuse a directory others can write to."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.stat(path)
    if info.st_mode & 0o022:
        raise PermissionError(
            "%s is writable by other users (mode %o). Run: chmod 700 %s" % (path, info.st_mode & 0o777, path)
        )
