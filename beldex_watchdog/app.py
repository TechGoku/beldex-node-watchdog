"""The long-running service: one monitor thread per node plus the shared parts."""

from __future__ import annotations

import json
import logging
import os
import signal
import threading
import time
from typing import Any, Dict, List, Optional, Sequence

from . import __version__, sdnotify
from .alerts import Alert, ChannelError, Channel, Dispatcher, Redactor, build_channels, http_request
from .config import Config
from .diagnostics import DiagnosticsCollector
from .engine import (
    STATE_CRITICAL, STATE_DOWN, STATE_HEALTHY, STATE_RESTARTING, STATE_WEDGED, NodeMonitor, Runner,
)
from .reference import ReferenceTracker
from .state import PauseControl, StateStore
from .statuspage import StatusServer
from .util import Clock, atomic_write_text, fmt_duration, run_command

log = logging.getLogger(__name__)

_CRITICAL_STATES = (STATE_WEDGED, STATE_DOWN, STATE_CRITICAL, STATE_RESTARTING)


class StartupError(Exception):
    pass


def overall_state(nodes: Sequence[Dict[str, Any]]) -> str:
    """One word for the whole machine: healthy, degraded, critical or paused."""
    active = [node for node in nodes if not node.get("paused_until")]
    if not active:
        return "paused" if nodes else "unknown"
    states = [node.get("state") for node in active]
    if any(state in _CRITICAL_STATES for state in states):
        return "critical"
    if all(state == STATE_HEALTHY for state in states):
        return "healthy"
    return "degraded"


class Watchdog:
    def __init__(
        self,
        config: Config,
        channels: Optional[Sequence[Channel]] = None,
        runner: Runner = run_command,
        clock: Optional[Clock] = None,
    ) -> None:
        self.config = config
        self.clock = clock or Clock()
        self.redactor = Redactor(config.secret_values())
        self.store = StateStore(config.watchdog.state_dir)
        try:
            self.store.load()
        except OSError as exc:
            raise StartupError("cannot use the state directory %s: %s" % (config.watchdog.state_dir, exc))
        self.pause = PauseControl(config.watchdog.state_dir)
        self.dispatcher = Dispatcher(
            list(channels) if channels is not None else build_channels(config),
            config.watchdog.host_label,
            config.alerts.max_per_hour,
            redactor=self.redactor,
        )
        self.reference = ReferenceTracker(config.reference, clock=self.clock) if config.reference.endpoints else None
        self.diagnostics = DiagnosticsCollector(config.diagnostics, config.watchdog.state_dir, runner)
        self.monitors: List[NodeMonitor] = [
            NodeMonitor(
                node, config, self.store, self.dispatcher, self.pause,
                runner=runner, diagnostics=self.diagnostics, reference=self.reference, clock=self.clock,
            )
            for node in config.nodes
        ]
        self.stop_event = threading.Event()
        self.started_at = self.clock.time()
        self.status_server: Optional[StatusServer] = None
        self._threads: List[threading.Thread] = []
        self._aux_threads: List[threading.Thread] = []
        self._unhealthy_logged = False

    # ------------------------------------------------------------------ #

    def start(self) -> None:
        cfg = self.config
        self.dispatcher.start()
        if self.reference is not None:
            thread = threading.Thread(target=self.reference.run, args=(self.stop_event,), name="reference", daemon=True)
            thread.start()
            self._aux_threads.append(thread)
        for monitor in self.monitors:
            self._threads.append(self._spawn_monitor(monitor))
        if cfg.status_page.enabled:
            server = StatusServer(cfg.status_page, self.status)
            try:
                server.start()
            except OSError as exc:
                raise StartupError(
                    "the status page could not listen on %s port %d (%s). Change [status_page] port, or set enabled = no."
                    % (cfg.status_page.bind, cfg.status_page.port, exc.strerror or exc)
                )
            self.status_server = server
            log.info("Status page: %s (this machine only)", server.url)
        if cfg.heartbeat is not None:
            thread = threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True)
            thread.start()
            self._aux_threads.append(thread)

        names = ", ".join(node.name for node in cfg.nodes)
        acting = [node.name for node in cfg.nodes if node.auto_restart or node.restart_when_down or node.restart_on_stall]
        summary = "Watching %d node%s (%s). Auto-restart: %s. Alerts go to: %s." % (
            len(cfg.nodes), "" if len(cfg.nodes) == 1 else "s", names,
            "on for " + ", ".join(acting) if acting else "off (alert only)",
            ", ".join(channel.name for channel in self.dispatcher.channels) or "the log only",
        )
        log.info("Beldex Watchdog %s started. %s", __version__, summary)
        self.store.add_event("", "info", "started", "Watchdog %s started. %s" % (__version__, summary), self.clock.time())
        if cfg.alerts.notify_on_start:
            self.dispatcher.submit(Alert("info", "Watchdog started", summary, key="started", ts=self.clock.time()))

    def _spawn_monitor(self, monitor: NodeMonitor) -> threading.Thread:
        thread = threading.Thread(target=monitor.run, args=(self.stop_event,), name="node-%s" % monitor.node.name, daemon=True)
        thread.start()
        return thread

    def run_forever(self) -> None:
        """Start everything and block until SIGTERM or SIGINT."""
        signal.signal(signal.SIGTERM, lambda *_: self.stop_event.set())
        signal.signal(signal.SIGINT, lambda *_: self.stop_event.set())
        self.start()
        sdnotify.ready("watching %d node(s)" % len(self.monitors))
        try:
            self.supervise()
        finally:
            self.shutdown()

    def supervise(self) -> None:
        last_save = 0.0
        while not self.stop_event.wait(1.0):
            healthy = self._threads_healthy()
            if healthy:
                sdnotify.keepalive(self._status_line())
            now = time.monotonic()
            if now - last_save >= 5.0:
                last_save = now
                self.store.save()
                self._write_status_file()

    def shutdown(self) -> None:
        self.stop_event.set()
        sdnotify.stopping()
        for thread in self._threads:
            thread.join(2.0)
        if self.status_server is not None:
            self.status_server.stop()
            self.status_server = None
        self.dispatcher.close(10.0)
        self.store.add_event("", "info", "stopped", "Watchdog stopped", self.clock.time())
        self.store.save(force=True)
        self._write_status_file()
        log.info("Beldex Watchdog stopped")

    # ------------------------------------------------------------------ #

    def _threads_healthy(self) -> bool:
        """True while every monitor thread is alive and making progress."""
        limits = self.config.thresholds
        now = self.clock.monotonic()
        healthy = True
        for index, monitor in enumerate(self.monitors):
            thread = self._threads[index]
            if not thread.is_alive() and not self.stop_event.is_set():
                log.error("Monitor thread for node %s stopped unexpectedly; starting it again", monitor.node.name)
                self._threads[index] = self._spawn_monitor(monitor)
                healthy = False
                continue
            allowed = self.config.watchdog.interval + 4 * limits.rpc_timeout + 90.0
            if monitor.busy_since_mono is not None:
                allowed += limits.restart_timeout + 300.0
            if now - monitor.heartbeat_mono > allowed:
                healthy = False
                if not self._unhealthy_logged:
                    self._unhealthy_logged = True
                    log.error("Monitor thread for node %s has made no progress for %s", monitor.node.name, fmt_duration(now - monitor.heartbeat_mono))
        if healthy:
            self._unhealthy_logged = False
        return healthy

    def _status_line(self) -> str:
        return "; ".join("%s: %s" % (monitor.node.name, monitor.state) for monitor in self.monitors)[:200]

    def _heartbeat_loop(self) -> None:
        heartbeat = self.config.heartbeat
        assert heartbeat is not None
        while not self.stop_event.is_set():
            try:
                status, _ = http_request("GET", heartbeat.url.reveal(), timeout=10.0)
                if not 200 <= status < 300:
                    log.warning("Heartbeat ping answered HTTP %d", status)
            except ChannelError as exc:
                log.warning("Heartbeat ping failed: %s", self.redactor.redact(str(exc)))
            if self.stop_event.wait(heartbeat.interval):
                break

    def status(self) -> Dict[str, Any]:
        """Everything the status page and `beldex-watchdog status` show. Contains no secrets."""
        nodes = [monitor.snapshot for monitor in self.monitors]
        cfg = self.config
        return {
            "generated_at": self.clock.time(),
            "overall": overall_state(nodes),
            "watchdog": {
                "version": __version__,
                "host_label": cfg.watchdog.host_label,
                "started_at": self.started_at,
                "interval": cfg.watchdog.interval,
                "pid": os.getpid(),
            },
            "nodes": nodes,
            "events": self.store.events(100),
            "alerts": self.dispatcher.stats(),
            "reference": self.reference.snapshot() if self.reference else {"enabled": False},
            "heartbeat": cfg.heartbeat is not None,
        }

    def _write_status_file(self) -> None:
        path = os.path.join(self.config.watchdog.state_dir, "status.json")
        try:
            atomic_write_text(path, json.dumps(self.status(), separators=(",", ":")))
        except OSError as exc:
            log.debug("Could not write %s: %s", path, exc)
