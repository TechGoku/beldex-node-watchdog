"""Minimal systemd notification support (sd_notify) without any dependency.

With `Type=notify` and `WatchdogSec=` in the unit file, systemd restarts the
watchdog itself if it ever stops sending keep-alive messages. So the thing
that watches the node is watched too.
"""

from __future__ import annotations

import os
import socket


def notify(message: str) -> bool:
    """Send a state message to systemd. Returns False when not running under systemd."""
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address:
        return False
    if address.startswith("@"):  # abstract namespace socket
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address)
            sock.sendall(message.encode("utf-8"))
        return True
    except OSError:
        return False


def ready(status: str = "") -> bool:
    return notify("READY=1" + ("\nSTATUS=%s" % status if status else ""))


def keepalive(status: str = "") -> bool:
    return notify("WATCHDOG=1" + ("\nSTATUS=%s" % status if status else ""))


def stopping() -> bool:
    return notify("STOPPING=1")
