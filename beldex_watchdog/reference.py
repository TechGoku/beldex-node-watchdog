"""Optional second opinion from other nodes on the network.

A daemon can believe it is fine while the network has moved on without it.
With one or more reference nodes configured (public RPC nodes work), the
watchdog learns two things it cannot learn locally:

* the network's real height, which separates "this node is stuck" from
  "the whole network is stalled" (restarting helps only in the first case);
* when the network last received an uptime proof from this master node.

Reference nodes are polled on their own thread, so a slow or unreachable one
never delays the checks of the local daemon. Their replies are untrusted.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Dict, List, Optional

from . import rpc
from .config import ReferenceConfig
from .util import Clock

log = logging.getLogger(__name__)


class ReferenceTracker:
    def __init__(
        self,
        config: ReferenceConfig,
        timeout: float = 8.0,
        clock: Optional[Clock] = None,
        caller: Callable[..., rpc.RpcResult] = rpc.call,
    ) -> None:
        self.config = config
        self.timeout = timeout
        self.clock = clock or Clock()
        self.caller = caller
        self._lock = threading.Lock()
        self._watched: Dict[str, str] = {}  # node name -> master node public key
        self._height: Optional[Dict[str, Any]] = None
        self._views: Dict[str, Dict[str, Any]] = {}
        self._preferred = 0
        self._last_error = ""

    @property
    def enabled(self) -> bool:
        return bool(self.config.endpoints)

    def _max_age(self) -> float:
        return max(3.0 * self.config.interval, 180.0)

    def watch(self, node_name: str, pubkey: str) -> None:
        with self._lock:
            self._watched[node_name] = pubkey

    def height_view(self, now: float) -> Optional[Dict[str, Any]]:
        with self._lock:
            view = self._height
        if view is None or now - view["checked_at"] > self._max_age():
            return None
        return dict(view)

    def master_node_view(self, node_name: str, now: float) -> Optional[Dict[str, Any]]:
        with self._lock:
            view = self._views.get(node_name)
        if view is None or now - view["checked_at"] > self._max_age():
            return None
        return dict(view)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "nodes": [endpoint.display for endpoint in self.config.endpoints],
                "height": dict(self._height) if self._height else None,
                "last_error": self._last_error,
            }

    def poll_once(self) -> bool:
        """Ask the reference nodes once. Returns True if one of them answered."""
        endpoints = list(self.config.endpoints)
        if not endpoints:
            return False
        count = len(endpoints)
        for offset in range(count):
            index = (self._preferred + offset) % count
            endpoint = endpoints[index]
            reply = self.caller(endpoint, "get_info", None, self.timeout, 256 * 1024)
            if not reply.ok or reply.result is None:
                self._note_error("%s: %s" % (endpoint.display, reply.error or reply.outcome))
                continue
            try:
                info = rpc.parse_info(reply.result)
            except ValueError as exc:
                self._note_error("%s: %s" % (endpoint.display, exc))
                continue
            now = self.clock.time()
            with self._lock:
                self._height = {"height": info.height, "nettype": info.nettype, "checked_at": now, "source": endpoint.display}
                self._preferred = index
                self._last_error = ""
                watched = dict(self._watched)
            for node_name, pubkey in watched.items():
                view = self._ask_about(endpoint, pubkey)
                if view is not None:
                    view.update({"checked_at": self.clock.time(), "source": endpoint.display})
                    with self._lock:
                        self._views[node_name] = view
            return True
        return False

    def _ask_about(self, endpoint: Any, pubkey: str) -> Optional[Dict[str, Any]]:
        params = {
            "master_node_pubkeys": [pubkey],
            "fields": ["master_node_pubkey", "active", "funded", "last_uptime_proof", "registration_height"],
        }
        reply = self.caller(endpoint, "get_master_nodes", params, self.timeout, 256 * 1024)
        if not reply.ok or reply.result is None:
            return None
        states = reply.result.get("master_node_states")
        if not isinstance(states, list):
            return None
        for entry in states[:8]:
            if isinstance(entry, dict) and entry.get("master_node_pubkey") == pubkey:
                parsed = rpc.parse_master_node_entry(entry)
                return {"found": True, "last_uptime_proof": parsed.last_uptime_proof, "active": parsed.active, "funded": parsed.funded}
        return {"found": False}

    def _note_error(self, message: str) -> None:
        with self._lock:
            self._last_error = message
        log.debug("Reference node problem: %s", message)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.poll_once()
            except Exception:
                log.exception("Unexpected error while asking the reference nodes")
            if stop.wait(self.config.interval):
                break


def reference_names(tracker: Optional[ReferenceTracker]) -> List[str]:
    return [endpoint.display for endpoint in tracker.config.endpoints] if tracker else []
