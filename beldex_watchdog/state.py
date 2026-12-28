"""Persistent state: what must survive a restart of the watchdog itself.

Kept on purpose:
* the restart history, so the restart limit cannot be reset by restarting the watchdog
* which problems were already announced, so a restart does not re-send every alert
* whether the RPC has ever answered ("armed"), so a wrong rpc_url never causes restarts
* recent events, for the status page

Files are written atomically with mode 0600 inside a 0700 directory.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from .util import atomic_write_text, clean_text, ensure_private_dir

log = logging.getLogger(__name__)

STATE_VERSION = 1
MAX_EVENTS = 200


class StateStore:
    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "state.json")
        self._lock = threading.Lock()
        self._nodes: Dict[str, Dict[str, Any]] = {}
        self._events: Deque[Dict[str, Any]] = deque(maxlen=MAX_EVENTS)
        self._dirty = False

    def load(self) -> None:
        ensure_private_dir(self.state_dir)
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            self._quarantine("cannot be read (%s)" % clean_text(str(exc), 120))
            return
        if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION or not isinstance(raw.get("nodes"), dict):
            self._quarantine("has an unexpected layout")
            return
        with self._lock:
            self._nodes = {str(name): data for name, data in raw["nodes"].items() if isinstance(data, dict)}
            events = raw.get("events")
            if isinstance(events, list):
                for event in events[-MAX_EVENTS:]:
                    if isinstance(event, dict) and isinstance(event.get("ts"), (int, float)):
                        self._events.append(event)

    def _quarantine(self, reason: str) -> None:
        """Set a damaged state file aside and start clean rather than crash."""
        aside = "%s.damaged-%d" % (self.path, int(time.time()))
        try:
            os.replace(self.path, aside)
            log.warning("State file %s %s. Moved it to %s and started with a clean state.", self.path, reason, aside)
        except OSError:
            log.warning("State file %s %s. Starting with a clean state.", self.path, reason)

    def get_node(self, name: str) -> Dict[str, Any]:
        """A copy of the saved state for one node (empty if there is none)."""
        with self._lock:
            return json.loads(json.dumps(self._nodes.get(name, {})))

    def put_node(self, name: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self._nodes[name] = json.loads(json.dumps(data))
            self._dirty = True

    def add_event(self, node: str, level: str, kind: str, message: str, ts: Optional[float] = None) -> Dict[str, Any]:
        event = {
            "ts": float(ts if ts is not None else time.time()),
            "node": node,
            "level": level,
            "kind": kind,
            "message": clean_text(message, 500),
        }
        with self._lock:
            self._events.append(event)
            self._dirty = True
        return event

    def events(self, limit: int = MAX_EVENTS) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(event) for event in list(self._events)[-limit:]]

    def save(self, force: bool = False) -> None:
        with self._lock:
            if not (self._dirty or force):
                return
            payload = json.dumps(
                {"version": STATE_VERSION, "saved_at": time.time(), "nodes": self._nodes, "events": list(self._events)},
                separators=(",", ":"),
            )
            self._dirty = False
        try:
            atomic_write_text(self.path, payload)
        except OSError as exc:
            with self._lock:
                self._dirty = True
            log.error("Could not save state to %s: %s", self.path, exc.strerror or exc)


class MemoryStore(StateStore):
    """Same interface, nothing written: used by `check`, which must leave no trace."""

    def __init__(self) -> None:
        super().__init__("")

    def load(self) -> None:
        return

    def save(self, force: bool = False) -> None:
        return


class PauseControl:
    """Maintenance pauses, written by `beldex-watchdog pause` and read by the daemon.

    While a node is paused the watchdog keeps observing it but sends no alerts
    and takes no action, so planned work does not trigger restarts.
    """

    def __init__(self, state_dir: str) -> None:
        self.path = os.path.join(state_dir, "pause.json")
        self._cache: Dict[str, float] = {}
        self._cache_mtime: Optional[float] = None
        self._lock = threading.Lock()

    def _read(self) -> Dict[str, float]:
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            self._cache, self._cache_mtime = {}, None
            return self._cache
        if mtime == self._cache_mtime:
            return self._cache
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            raw = {}
        cleaned: Dict[str, float] = {}
        if isinstance(raw, dict):
            for name, until in raw.items():
                if isinstance(name, str) and isinstance(until, (int, float)) and not isinstance(until, bool):
                    cleaned[name] = float(until)
        self._cache, self._cache_mtime = cleaned, mtime
        return cleaned

    def paused_until(self, node: str, now: float) -> Optional[float]:
        """The time a pause for this node ends, or None if it is not paused."""
        with self._lock:
            data = self._read()
            until = max(data.get(node, 0.0), data.get("*", 0.0))
        return until if until > now else None

    def set(self, node: str, until: float) -> None:
        with self._lock:
            data = dict(self._read())
            data[node] = until
            self._write(data)

    def clear(self, node: Optional[str] = None) -> None:
        with self._lock:
            data = {} if node is None else {k: v for k, v in self._read().items() if k != node}
            self._write(data)

    def _write(self, data: Dict[str, float]) -> None:
        ensure_private_dir(os.path.dirname(self.path))
        now = time.time()
        live = {name: until for name, until in data.items() if until > now}
        atomic_write_text(self.path, json.dumps(live))
        self._cache_mtime = None
        # `sudo beldex-watchdog pause` runs as root, but the service must be able
        # to read the file: hand it to whoever owns the state directory.
        try:
            owner = os.stat(os.path.dirname(self.path))
            if os.geteuid() == 0 and owner.st_uid != 0:
                os.chown(self.path, owner.st_uid, owner.st_gid)
        except OSError:
            pass
