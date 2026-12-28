"""Plain-text rendering of the status for the terminal (`check` and `status`)."""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict, List, Optional, TextIO

from .util import clean_text, fmt_duration, fmt_utc

_STATE_WORDS = {
    "healthy": ("HEALTHY", "ok"),
    "starting": ("STARTING", "info"),
    "degraded": ("NEEDS ATTENTION", "warn"),
    "unresponsive": ("NOT ANSWERING", "warn"),
    "critical": ("CRITICAL", "crit"),
    "wedged": ("HUNG", "crit"),
    "down": ("STOPPED", "crit"),
    "restarting": ("RESTARTING", "info"),
    "unknown": ("NOT CHECKED YET", "unknown"),
}
_SYMBOLS = {"ok": "✔", "warn": "▲", "crit": "✖", "unknown": "·", "info": "•"}
_COLOURS = {"ok": "32", "warn": "33", "crit": "31", "unknown": "2", "info": "36"}


def use_colour(stream: TextIO) -> bool:
    """Colour only for an interactive terminal, and never when NO_COLOR is set."""
    if os.environ.get("NO_COLOR") is not None or os.environ.get("TERM") == "dumb":
        return False
    return hasattr(stream, "isatty") and stream.isatty()


class Painter:
    def __init__(self, colour: bool) -> None:
        self.colour = colour

    def paint(self, text: str, kind: str, bold: bool = False) -> str:
        if not self.colour:
            return text
        codes = [_COLOURS.get(kind, "0")]
        if bold:
            codes.insert(0, "1")
        return "\x1b[%sm%s\x1b[0m" % (";".join(codes), text)

    def dim(self, text: str) -> str:
        return "\x1b[2m%s\x1b[0m" % text if self.colour else text

    def bold(self, text: str) -> str:
        return "\x1b[1m%s\x1b[0m" % text if self.colour else text


def _wrap(text: str, indent: int, width: int) -> List[str]:
    """Word-wrap with a hanging indent so long summaries stay readable."""
    import textwrap

    return textwrap.wrap(text, width=max(40, width - indent), break_long_words=False, break_on_hyphens=False) or [""]


def render_status(status: Dict[str, Any], colour: bool = False, width: int = 100, events: int = 8) -> str:
    """The whole status as text. Every string in `status` is already cleaned."""
    paint = Painter(colour)
    lines: List[str] = []
    watchdog = status.get("watchdog") or {}
    head = "Beldex Watchdog %s · %s · %s" % (
        watchdog.get("version", "?"), watchdog.get("host_label", "?"), fmt_utc(status.get("generated_at")),
    )
    lines.append(paint.bold(head))
    now = float(status.get("generated_at") or time.time())

    for node in status.get("nodes") or []:
        word, kind = _STATE_WORDS.get(node.get("state"), _STATE_WORDS["unknown"])
        paused_until = node.get("paused_until")
        if paused_until and paused_until > now:
            word, kind = "PAUSED (%s)" % word.lower(), "unknown"
        where = " · ".join(part for part in (node.get("unit"), node.get("rpc_address")) if part)
        lines.append("")
        lines.append("%s %s  %s  %s" % (paint.paint("●", kind), paint.bold(str(node.get("name"))), paint.paint(word, kind, bold=True), paint.dim(where)))
        if paused_until and paused_until > now:
            lines.append("  " + paint.dim("paused until %s: no alerts, no restarts" % fmt_utc(paused_until)))
        for check in node.get("checks") or []:
            status_key = check.get("status", "unknown")
            symbol = paint.paint(_SYMBOLS.get(status_key, "·"), status_key)
            title = "%-22s" % clean_text(check.get("title", ""), 40)
            body = _wrap(str(check.get("summary", "")), 27, width)
            lines.append("  %s %s %s" % (symbol, title, body[0]))
            for extra in body[1:]:
                lines.append(" " * 27 + extra)
            if check.get("advice"):
                for extra in _wrap("→ " + str(check["advice"]), 27, width):
                    lines.append(" " * 27 + paint.dim(extra))
        protection = node.get("protection") or {}
        if protection:
            lines.append("  " + paint.dim(_protection_line(protection)))

    shown = (status.get("events") or [])[-events:] if events else []
    if shown:
        lines.append("")
        lines.append(paint.bold("Recent events"))
        for event in shown:
            level = event.get("level", "info")
            stamp = time.strftime("%m-%d %H:%M:%S", time.gmtime(float(event.get("ts", 0))))
            lines.append("  %s  %s %-10s %s" % (paint.dim(stamp), paint.paint(_SYMBOLS.get(level, "•"), level), clean_text(event.get("node") or "watchdog", 10), event.get("message", "")))
    alerts = status.get("alerts") or {}
    if alerts:
        channels = ", ".join(alerts.get("channels") or []) or "none (log only)"
        lines.append("")
        lines.append(paint.dim("Alert channels: %s · sent %s, failed %s, held back %s" % (channels, alerts.get("sent", 0), alerts.get("failed", 0), alerts.get("suppressed", 0))))
        if alerts.get("last_error"):
            lines.append(paint.dim("Last delivery problem: %s" % alerts["last_error"]))
    return "\n".join(lines)


def _protection_line(protection: Dict[str, Any]) -> str:
    if not protection.get("any_restart"):
        return "Auto-restart: off (alert only)"
    parts = ["Auto-restart: on" if protection.get("auto_restart") else "Auto-restart: off for hangs"]
    if protection.get("restart_when_down"):
        parts.append("starts a stopped daemon")
    if protection.get("restart_on_stall"):
        parts.append("restarts a stuck sync")
    parts.append("armed" if protection.get("armed") else "not armed yet (waiting for the first RPC answer)")
    parts.append("%s of %s restarts used in %s" % (protection.get("restarts_used", 0), protection.get("max_restarts", 0), fmt_duration(protection.get("restart_window"))))
    if protection.get("grace_left"):
        parts.append("startup grace %s left" % fmt_duration(protection["grace_left"]))
    return " · ".join(parts)


def exit_code_for(status: Dict[str, Any]) -> int:
    """0 healthy, 1 warning, 2 critical: the convention monitoring tools expect."""
    worst = 0
    for node in status.get("nodes") or []:
        state = node.get("state")
        if state in ("wedged", "down", "critical", "unresponsive"):
            worst = max(worst, 2)
        elif state != "healthy":
            worst = max(worst, 1)
        for check in node.get("checks") or []:
            worst = max(worst, {"crit": 2, "warn": 1}.get(check.get("status"), 0))
    return worst


def terminal_width(default: int = 100) -> int:
    try:
        return max(60, min(140, os.get_terminal_size(sys.stdout.fileno()).columns))
    except (OSError, ValueError, AttributeError):
        return default


def print_chat_bubble(text: str, stream: Optional[TextIO] = None, colour: bool = False) -> None:
    """Show an alert the way it would arrive in a chat (used by the demo)."""
    out = stream or sys.stdout
    paint = Painter(colour)
    rows = []
    for line in text.split("\n"):
        rows.extend(_wrap(line, 4, 92))
    width = max(len(row) for row in rows)
    out.write(paint.dim("  ┌─ alert " + "─" * max(0, width - 6) + "┐") + "\n")
    for row in rows:
        out.write(paint.dim("  │ ") + row + " " * (width - len(row)) + paint.dim(" │") + "\n")
    out.write(paint.dim("  └" + "─" * (width + 2) + "┘") + "\n")
    out.flush()
