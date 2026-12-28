"""Decision logic for one node: observe, judge, alert, and (if allowed) restart.

The rule that matters most is how a restart is decided. All of these must hold:

1. the RPC gave *no answer at all* (timeout or refused) on several probes in a
   row, for at least `wedge_after`;
2. the daemon process is confirmed to be running (alive but silent = hung);
3. the process is older than `startup_grace` (a starting daemon is slow, not hung);
4. the RPC has answered at least once before ("armed"), so a wrong `rpc_url`
   can never cause a restart;
5. fewer than `max_restarts` restarts happened within `restart_window`;
6. auto-restart is switched on for the node and the node is not paused.

Anything short of that produces an alert, not an action.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

from . import rpc
from .alerts import Alert, CheckAlertTracker, Dispatcher
from .config import SEVERITY_RANK, Config, NodeConfig
from .diagnostics import DiagnosticsCollector, describe_threads
from .process import NOT_RUNNING, RUNNING, UNKNOWN, ProcessInfo, ProcessInspector
from .rpc import MasterNodeState, NodeInfo, RpcResult
from .state import PauseControl, StateStore
from .util import Clock, CommandResult, clean_text, fmt_bytes, fmt_duration, fmt_int, fmt_utc, run_command

log = logging.getLogger(__name__)

STATE_UNKNOWN = "unknown"
STATE_HEALTHY = "healthy"
STATE_STARTING = "starting"
STATE_DEGRADED = "degraded"
STATE_CRITICAL = "critical"
STATE_UNRESPONSIVE = "unresponsive"
STATE_WEDGED = "wedged"
STATE_DOWN = "down"
STATE_RESTARTING = "restarting"

# A daemon with less downtime credit than this is deregistered outright instead
# of being decommissioned first (DECOMMISSION_MINIMUM: two hours of blocks).
DECOMMISSION_MINIMUM_BLOCKS = 240
HISTORY_LENGTH = 240

Runner = Callable[[Sequence[str], float], CommandResult]


@dataclass
class Check:
    key: str
    title: str
    status: str  # ok | warn | crit | unknown
    summary: str
    advice: str = ""
    alert: bool = True  # False: show it, but do not send an alert for it (yet)
    since: Optional[float] = None  # when the problem really began, if known

    def to_public(self) -> Dict[str, Any]:
        return {"key": self.key, "title": self.title, "status": self.status, "summary": self.summary, "advice": self.advice}


class RpcProber:
    """The RPC calls a monitor makes; replaced by a scripted fake in tests."""

    def __init__(self, node: NodeConfig, timeout: float) -> None:
        self.endpoint = node.rpc
        self.timeout = timeout

    def get_info(self) -> RpcResult:
        return rpc.get_info(self.endpoint, self.timeout)

    def get_master_node_status(self) -> RpcResult:
        return rpc.get_master_node_status(self.endpoint, self.timeout)


def disk_free_bytes(path: str) -> Optional[int]:
    try:
        stats = os.statvfs(path)
    except OSError:
        return None
    return stats.f_bavail * stats.f_frsize


class NodeMonitor:
    def __init__(
        self,
        node: NodeConfig,
        config: Config,
        store: StateStore,
        dispatcher: Dispatcher,
        pause: PauseControl,
        prober: Optional[Any] = None,
        inspector: Optional[Any] = None,
        runner: Runner = run_command,
        diagnostics: Optional[DiagnosticsCollector] = None,
        reference: Optional[Any] = None,
        clock: Optional[Clock] = None,
        disk_free: Callable[[str], Optional[int]] = disk_free_bytes,
        observe_only: bool = False,
    ) -> None:
        # observe_only: judge and report, but never alert, restart or save state.
        self.observe_only = observe_only
        self.node = node
        self.config = config
        self.limits = config.thresholds
        self.store = store
        self.dispatcher = dispatcher
        self.pause = pause
        self.prober = prober or RpcProber(node, config.thresholds.rpc_timeout)
        self.inspector = inspector or ProcessInspector(node, runner)
        self.runner = runner
        self.diagnostics = diagnostics
        self.reference = reference
        self.clock = clock or Clock()
        self.disk_free = disk_free

        saved = store.get_node(node.name)
        self._fingerprint = hashlib.sha256(("%s%s" % (node.rpc.display, node.rpc.path)).encode()).hexdigest()[:16]
        # "Armed" is only carried over if the RPC address is still the one that answered.
        self.armed = saved.get("armed") is True and saved.get("rpc_fingerprint") == self._fingerprint
        self.restart_history: List[float] = [float(ts) for ts in saved.get("restart_history", []) if isinstance(ts, (int, float))]
        self.was_registered = saved.get("was_registered") is True
        self.deregistered_at = float(saved.get("deregistered_at") or 0.0)
        self.unlock_height_seen = int(saved.get("unlock_height_seen") or 0)
        pubkey = saved.get("mn_pubkey")
        self.mn_pubkey = pubkey if isinstance(pubkey, str) and len(pubkey) == 64 else ""
        self.last_ok_wall: Optional[float] = saved.get("last_ok_wall") if isinstance(saved.get("last_ok_wall"), (int, float)) else None
        self.last_ok_height: Optional[int] = saved.get("last_ok_height") if isinstance(saved.get("last_ok_height"), int) else None
        self.tracker = CheckAlertTracker(node.name, config.alerts, saved.get("alerts"))

        now_mono = self.clock.monotonic()
        self.started_mono = now_mono
        self.fail_count = 0
        self.fail_since_mono: Optional[float] = None
        self.fail_since_wall: Optional[float] = None
        self.unresp_count = 0
        self.unresp_since_mono: Optional[float] = None
        self.unresp_since_wall: Optional[float] = None
        self.down_since_mono: Optional[float] = None
        self.down_since_wall: Optional[float] = None
        self.last_info: Optional[NodeInfo] = None
        self.last_mn: Optional[MasterNodeState] = None
        self.mn_error = ""
        self.last_height: Optional[int] = None
        self.height_changed_mono = now_mono
        self.last_restart_mono: Optional[float] = None
        self.last_restart_wall: Optional[float] = None
        self.last_restart_ok: Optional[bool] = None
        self.limit_alerted = False
        self.state = STATE_UNKNOWN
        self.state_since = self.clock.time()
        self.history: Deque[Tuple[float, str, Optional[float]]] = deque(maxlen=HISTORY_LENGTH)
        self._held: Dict[str, float] = {}
        self.snapshot: Dict[str, Any] = self._build_snapshot([], None, ProcessInfo(UNKNOWN), None, 0.0, self.clock.time())
        self.heartbeat_mono = now_mono
        self.busy_since_mono: Optional[float] = None  # set while a restart is being carried out
        self._last_probe: Optional[RpcResult] = None
        self.ticks = 0

    # ------------------------------------------------------------------ #
    # Main loop
    # ------------------------------------------------------------------ #

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            started = self.clock.monotonic()
            try:
                self.tick()
            except Exception:
                log.exception("Unexpected error while checking node %s; will try again", self.node.name)
            self.heartbeat_mono = self.clock.monotonic()
            elapsed = self.heartbeat_mono - started
            if stop.wait(max(0.5, self.config.watchdog.interval - elapsed)):
                break

    def tick(self) -> List[Check]:
        """Run one full observation and act on it. Returns the checks (for `check`)."""
        now = self.clock.time()
        mono = self.clock.monotonic()
        self.ticks += 1
        paused_until = self.pause.paused_until(self.node.name, now)
        paused = paused_until is not None

        proc: ProcessInfo = self.inspector.inspect()
        probe: RpcResult = self.prober.get_info()
        info: Optional[NodeInfo] = None
        if probe.ok and probe.result is not None:
            try:
                info = rpc.parse_info(probe.result)
            except ValueError as exc:
                probe = RpcResult(rpc.OUTCOME_ERROR, probe.latency, "parse", clean_text(str(exc), 120))

        if info is not None:
            self._on_answer(info, now, mono)
        else:
            self._on_no_answer(probe, now, mono)

        if proc.state == NOT_RUNNING:
            if self.down_since_mono is None:
                self.down_since_mono, self.down_since_wall = mono, now
        else:
            self.down_since_mono = self.down_since_wall = None

        self.history.append((now, probe.outcome, round(probe.latency * 1000.0, 1) if probe.ok else None))
        self._last_probe = probe

        grace_left = self._grace_left(proc, mono)
        checks, action = self._evaluate(info, probe, proc, grace_left, paused, paused_until, now, mono)
        new_state = self._derive_state(info, probe, proc, grace_left, checks)
        self._set_state(new_state, now)
        self.snapshot = self._build_snapshot(checks, info, proc, paused_until, grace_left, now, probe)

        if self.observe_only:
            return checks
        for alert in self.tracker.process(checks, paused, now):
            # Every alert is also an event, so the status page keeps the whole story.
            self._event(alert.severity, "alert", "%s: %s" % (alert.title, alert.body.split("\n", 1)[0]), now)
            self.dispatcher.submit(alert)
        self._persist()

        if action is not None:
            self.busy_since_mono = self.clock.monotonic()
            try:
                self._restart(action, proc, checks, info, paused_until, now)
            finally:
                self.busy_since_mono = None
        return checks

    # ------------------------------------------------------------------ #
    # Observation bookkeeping
    # ------------------------------------------------------------------ #

    def _on_answer(self, info: NodeInfo, now: float, mono: float) -> None:
        if not self.armed:
            self.armed = True
            log.info("Node %s: RPC answered; auto-restart protection is now armed", self.node.name)
        self.fail_count = self.unresp_count = 0
        self.fail_since_mono = self.fail_since_wall = None
        self.unresp_since_mono = self.unresp_since_wall = None
        self.limit_alerted = False
        self.last_info = info
        self.last_ok_wall = now
        self.last_ok_height = info.height
        if self.last_height is None or info.height != self.last_height:
            self.last_height = info.height
            self.height_changed_mono = mono

        self.last_mn, self.mn_error = None, ""
        wants_mn = self.node.master_node if self.node.master_node is not None else info.master_node
        if wants_mn:
            reply = self.prober.get_master_node_status()
            if reply.ok and reply.result is not None:
                try:
                    self.last_mn = rpc.parse_master_node_status(reply.result)
                except ValueError as exc:
                    self.mn_error = clean_text(str(exc), 120)
            else:
                self.mn_error = reply.error or "no reply"
            if self.last_mn is not None and self.last_mn.pubkey:
                self.mn_pubkey = self.last_mn.pubkey
                if self.reference is not None:
                    self.reference.watch(self.node.name, self.mn_pubkey)

    def _on_no_answer(self, probe: RpcResult, now: float, mono: float) -> None:
        self.fail_count += 1
        if self.fail_since_mono is None:
            self.fail_since_mono, self.fail_since_wall = mono, now
        if probe.unresponsive:
            self.unresp_count += 1
            if self.unresp_since_mono is None:
                self.unresp_since_mono, self.unresp_since_wall = mono, now
        else:
            # The daemon answered (badly). It is not frozen, so the silence streak ends.
            self.unresp_count = 0
            self.unresp_since_mono = self.unresp_since_wall = None

    def _grace_left(self, proc: ProcessInfo, mono: float) -> float:
        """Seconds of startup grace remaining (0 when the daemon should be fully up)."""
        grace = self.limits.startup_grace
        left = 0.0
        if proc.age is not None:
            left = grace - proc.age
        elif not self.observe_only:
            # Process age unknown: fall back to how long the watchdog itself has run.
            left = grace - (mono - self.started_mono)
        if self.last_restart_mono is not None:
            left = max(left, grace - (mono - self.last_restart_mono))
        return max(0.0, left)

    def _by_hand(self, lead: str) -> str:
        """'<lead>: <command>' when the restart command is known, otherwise just '<lead>.'"""
        command = self.node.restart_hint
        return "%s: %s" % (lead, command) if command else "%s." % lead

    def _restart_spacing_left(self, mono: float) -> float:
        """Seconds to wait after the last restart attempt before another one is allowed."""
        if self.last_restart_mono is None:
            return 0.0
        return max(0.0, self.limits.startup_grace - (mono - self.last_restart_mono))

    def _held_for(self, key: str, active: bool, mono: float) -> float:
        """How long a condition has been continuously true."""
        if not active:
            self._held.pop(key, None)
            return 0.0
        return mono - self._held.setdefault(key, mono)

    # ------------------------------------------------------------------ #
    # Judgement
    # ------------------------------------------------------------------ #

    def _evaluate(
        self,
        info: Optional[NodeInfo],
        probe: RpcResult,
        proc: ProcessInfo,
        grace_left: float,
        paused: bool,
        paused_until: Optional[float],
        now: float,
        mono: float,
    ) -> Tuple[List[Check], Optional[str]]:
        """Build every check and decide whether a restart is due ("wedge", "down", "stall" or None)."""
        checks: List[Check] = []
        action: Optional[str] = None

        rpc_check, wedged = self._check_rpc(info, probe, proc, grace_left, now, mono)
        if wedged:
            decision, reason = self._plan("wedge", grace_left, paused_until, now)
            rpc_check.advice = reason
            if decision:
                action = "wedge"
        checks.append(rpc_check)

        proc_check, down_confirmed = self._check_process(proc, now, mono)
        if proc_check is not None:
            if down_confirmed:
                decision, reason = self._plan("down", self._restart_spacing_left(mono), paused_until, now)
                proc_check.advice = reason
                if decision and action is None:
                    action = "down"
            checks.append(proc_check)

        if info is not None:
            sync_check, stalled_with_evidence = self._check_sync(info, mono)
            if stalled_with_evidence and self.node.restart_on_stall:
                decision, reason = self._plan("stall", grace_left, paused_until, now)
                sync_check.advice = reason
                if decision and action is None:
                    action = "stall"
            checks.append(sync_check)
            peers = self._check_peers(info, mono)
            if peers is not None:
                checks.append(peers)
            checks.extend(self._check_master_node(info, now))
        else:
            checks.append(Check("sync", "Sync", "unknown", "no data while the RPC is not answering"))

        network = self._check_network_view(info, now)
        if network is not None:
            checks.append(network)
        disk = self._check_disk(info)
        if disk is not None:
            checks.append(disk)
        return checks, action

    def _check_rpc(
        self, info: Optional[NodeInfo], probe: RpcResult, proc: ProcessInfo, grace_left: float, now: float, mono: float
    ) -> Tuple[Check, bool]:
        title = "RPC"
        if info is not None:
            return Check("rpc", title, "ok", "answered in %d ms (height %s)" % (round(probe.latency * 1000), fmt_int(info.height))), False

        limits = self.limits
        if proc.state == NOT_RUNNING:
            return Check("rpc", title, "warn", "not answering because the daemon is not running", alert=False), False

        alive = proc.state == RUNNING or self.node.process_mode == "none"
        if alive and grace_left > 0:
            started = "started %s ago" % fmt_duration(proc.age) if proc.age is not None else "was started recently"
            return (
                Check("rpc", title, "warn", "not answering yet: the daemon %s (startup grace ends in %s)" % (started, fmt_duration(grace_left)), alert=False),
                False,
            )

        if not probe.unresponsive:
            lasted = mono - self.fail_since_mono if self.fail_since_mono is not None else 0.0
            persistent = self.fail_count >= limits.wedge_min_failures and lasted >= limits.wedge_after
            hint = self.node.log_hint
            return (
                Check(
                    "rpc", title, "crit" if persistent else "warn",
                    "the daemon answers, but with an error%s: %s" % (" for %s" % fmt_duration(lasted) if persistent else "", probe.error or "unknown"),
                    advice="The daemon is reachable, so the watchdog will not restart it. Look at %s." % hint if persistent else "",
                    alert=persistent, since=self.fail_since_wall,
                ),
                False,
            )

        silent_for = mono - self.unresp_since_mono if self.unresp_since_mono is not None else 0.0
        confirmed = self.unresp_count >= limits.wedge_min_failures and silent_for >= limits.wedge_after
        silent_for = max(silent_for, probe.latency)
        if not confirmed:
            return (
                Check(
                    "rpc", title, "warn",
                    "no answer (%d probe%s in a row, %s). Watching before deciding it is hung."
                    % (self.unresp_count, "" if self.unresp_count == 1 else "s", fmt_duration(silent_for)),
                    alert=False,
                ),
                False,
            )
        if not alive:
            return (
                Check(
                    "rpc", title, "crit",
                    "no answer for %s, and the watchdog cannot tell whether the process is running (%s)" % (fmt_duration(silent_for), proc.detail or "unknown"),
                    advice="It will not restart a process it cannot see. Check 'unit' in the config. " + self._by_hand("Restart it by hand"),
                    since=self.unresp_since_wall,
                ),
                False,
            )
        who = "pid %d, up %s" % (proc.pid, fmt_duration(proc.age)) if proc.pid else "process running"
        last_good = ""
        if self.last_ok_wall:
            last_good = " Last answer: %s%s." % (fmt_utc(self.last_ok_wall), ", height %s" % fmt_int(self.last_ok_height) if self.last_ok_height else "")
        return (
            Check(
                "rpc", "Not responding (hung)", "crit",
                "the daemon has not answered its RPC for %s although its process is still running (%s). This is the known hang where beldexd freezes without logging anything.%s"
                % (fmt_duration(silent_for), who, last_good),
                since=self.unresp_since_wall,
            ),
            True,
        )

    def _check_process(self, proc: ProcessInfo, now: float, mono: float) -> Tuple[Optional[Check], bool]:
        if self.node.process_mode == "none":
            return None, False
        title = "Process"
        if proc.state == RUNNING:
            self._held_for("proc_unknown", False, mono)
            text = "running, pid %s, up %s" % (proc.pid, fmt_duration(proc.age))
            if proc.restarts:
                text += " (systemd restarted it %d time%s)" % (proc.restarts, "" if proc.restarts == 1 else "s")
            return Check("process", title, "ok", text), False
        if proc.state == NOT_RUNNING:
            self._held_for("proc_unknown", False, mono)
            down_for = mono - self.down_since_mono if self.down_since_mono is not None else 0.0
            if down_for >= self.limits.down_after:
                return (
                    Check(
                        "process", "Daemon is not running", "crit",
                        "the daemon has not been running for %s (%s)." % (fmt_duration(down_for), proc.detail or "stopped"),
                        since=self.down_since_wall,
                    ),
                    True,
                )
            return (
                Check("process", title, "warn", "not running (%s); alerting if it stays down for %s" % (proc.detail or "stopped", fmt_duration(self.limits.down_after)), alert=False),
                False,
            )
        held = self._held_for("proc_unknown", True, mono)
        return (
            Check("process", title, "warn", "cannot be checked: %s" % (proc.detail or "unknown reason"), alert=held >= self.limits.stall_warn_after),
            False,
        )

    def _network_height(self, info: NodeInfo) -> Tuple[Optional[int], str]:
        """Best knowledge of the network's height, and where it came from."""
        if self.reference is not None:
            view = self.reference.height_view(self.clock.time())
            if view is not None and view.get("nettype") == info.nettype:
                return int(view["height"]), "reference"
        if info.target_height > info.height:
            return info.target_height, "peers"
        return None, ""

    def _check_sync(self, info: NodeInfo, mono: float) -> Tuple[Check, bool]:
        limits = self.limits
        network, source = self._network_height(info)
        lag = max(0, network - info.height) if network is not None else 0
        stalled_for = mono - self.height_changed_mono
        behind_for = self._held_for("behind", lag >= limits.lag_warn_blocks, mono)
        here = "height %s" % fmt_int(info.height)

        if stalled_for >= limits.stall_crit_after:
            if source == "reference" and lag < limits.lag_warn_blocks:
                return (
                    Check("sync", "Sync", "warn", "no new block for %s at %s. The reference node is at the same height, so the whole network looks stalled; restarting would not help." % (fmt_duration(stalled_for), here)),
                    False,
                )
            text = "no new block for %s (stuck at %s)" % (fmt_duration(stalled_for), here)
            if lag:
                text += ", %s blocks behind the network" % fmt_int(lag)
            evidence = source == "reference" and lag >= limits.lag_warn_blocks
            advice = self._by_hand("A restart usually clears a stuck sync")
            return Check("sync", "Sync is stuck", "crit", text + ".", advice=advice), evidence
        if lag >= limits.lag_warn_blocks:
            return (
                Check(
                    "sync", "Sync", "warn",
                    "catching up: %s blocks behind the network (%s of %s)" % (fmt_int(lag), here, fmt_int(network)),
                    alert=behind_for >= limits.stall_crit_after,
                ),
                False,
            )
        if stalled_for >= limits.stall_warn_after:
            return Check("sync", "Sync", "warn", "no new block for %s (%s)" % (fmt_duration(stalled_for), here)), False
        text = "%s, last new block %s ago" % (here, fmt_duration(stalled_for))
        if network is not None:
            text = "%s, in step with the network" % here
        return Check("sync", "Sync", "ok", text), False

    def _check_peers(self, info: NodeInfo, mono: float) -> Optional[Check]:
        if info.peers_out is None or info.peers_in is None:
            return None
        total = info.peers_out + info.peers_in
        held = self._held_for("no_peers", total == 0, mono)
        if info.offline:
            return Check("peers", "Peers", "warn", "the daemon runs in offline mode")
        if total == 0:
            persistent = held >= self.limits.stall_warn_after
            return Check("peers", "Peers", "crit" if persistent else "warn", "no peer connections%s" % (" for %s" % fmt_duration(held) if persistent else ""), alert=persistent)
        if info.peers_out == 0:
            return Check("peers", "Peers", "warn", "no outgoing connections (%d incoming)" % info.peers_in, alert=False)
        return Check("peers", "Peers", "ok", "%d outgoing, %d incoming" % (info.peers_out, info.peers_in))

    def _proof_limits(self, nettype: str) -> Tuple[float, float, float]:
        frequency, validity = rpc.PROOF_TIMING.get(nettype, rpc.PROOF_TIMING["mainnet"])
        warn_after = self.limits.proof_warn_after or frequency * 1.25
        crit_after = self.limits.proof_crit_after or validity * 0.84
        return warn_after, max(warn_after, crit_after), validity

    def _check_master_node(self, info: NodeInfo, now: float) -> List[Check]:
        wants_mn = self.node.master_node if self.node.master_node is not None else info.master_node
        if not wants_mn:
            return []
        mn = self.last_mn
        if mn is None:
            return [Check("master_node", "Master node", "unknown", "status not available (%s)" % (self.mn_error or "no data"))]
        if not mn.is_master_node:
            return [Check("master_node", "Master node", "warn", "the daemon is not running in master node mode (it needs --master-node)")]

        checks: List[Check] = []
        block_time = float(info.block_target)
        if not mn.registered:
            if self.was_registered:
                expected = bool(self.unlock_height_seen) and info.height >= self.unlock_height_seen
                if not self.deregistered_at:
                    self.deregistered_at = now
                    if expected:
                        self._event("info", "unlocked", "The stake unlock completed; the node left the master node list", now)
                    else:
                        self._event("crit", "deregistered", "The node is no longer in the master node list", now)
                if expected:
                    checks.append(Check("master_node", "Master node", "warn", "the stake unlock completed, so the node left the master node list as requested", alert=False))
                elif now - self.deregistered_at < 86400.0:
                    checks.append(
                        Check(
                            "master_node", "Master node deregistered", "crit",
                            "this node is no longer in the master node list. It was registered when the watchdog last saw it.",
                            advice="A deregistration locks the stake for 30 days. The daemon log shows the reason.",
                            since=self.deregistered_at,
                        )
                    )
                else:
                    checks.append(Check("master_node", "Master node", "warn", "not registered (it left the master node list on %s)" % fmt_utc(self.deregistered_at), alert=False))
            else:
                checks.append(Check("master_node", "Master node", "warn", "not registered yet", alert=False))
            return checks

        self.was_registered = True
        self.deregistered_at = 0.0
        self.unlock_height_seen = mn.requested_unlock_height

        if not mn.funded:
            staked = ""
            if mn.total_contributed is not None and mn.staking_requirement:
                staked = ": %s of %s BDX staked" % (fmt_int(mn.total_contributed // 10**9), fmt_int(mn.staking_requirement // 10**9))
            checks.append(Check("master_node", "Master node", "ok", "registered, awaiting contributions%s" % staked))
            return checks

        credit = mn.earned_downtime_blocks
        if not mn.active:
            text = "DECOMMISSIONED"
            if mn.state_height is not None and info.height > mn.state_height:
                text += " %s ago (at height %s)" % (fmt_duration((info.height - 1 - mn.state_height) * block_time), fmt_int(mn.state_height))
            if credit is not None and credit > 0:
                text += ". It will be deregistered in about %s unless it passes the network's tests again" % fmt_duration(credit * block_time)
            if mn.reasons:
                text += ". Reason given by the network: %s" % ", ".join(mn.reasons)
            checks.append(
                Check(
                    "master_node", "Master node decommissioned", "crit", text + ".",
                    advice="Fix the cause; the node is recommissioned automatically once it passes tests again.",
                )
            )
        else:
            text = "active"
            if credit is not None:
                text += ", %s of downtime credit" % fmt_duration(max(0, credit) * block_time)
                if credit < DECOMMISSION_MINIMUM_BLOCKS:
                    text += " (below the 2h needed to be decommissioned rather than deregistered)"
            if mn.requested_unlock_height:
                blocks_left = max(0, mn.requested_unlock_height - info.height)
                text += "; unlock requested, leaves the list in about %s" % fmt_duration(blocks_left * block_time)
            checks.append(Check("master_node", "Master node", "ok", text))

        warn_after, crit_after, validity = self._proof_limits(info.nettype)
        if mn.last_uptime_proof <= 0:
            uptime = now - info.start_time if info.start_time else None
            if uptime is not None and uptime < warn_after:
                checks.append(Check("uptime_proof", "Uptime proof", "ok", "none yet (the daemon started %s ago)" % fmt_duration(uptime)))
            else:
                checks.append(Check("uptime_proof", "Uptime proof", "warn", "the daemon has not recorded an uptime proof"))
        else:
            age = max(0.0, now - mn.last_uptime_proof)
            if age >= crit_after:
                checks.append(
                    Check(
                        "uptime_proof", "Uptime proof overdue", "crit",
                        "the last uptime proof was sent %s ago. The network treats the node as down after %s." % (fmt_duration(age), fmt_duration(validity)),
                        advice="Check that the storage server and belnet are running and that the daemon is in sync.",
                    )
                )
            elif age >= warn_after:
                checks.append(Check("uptime_proof", "Uptime proof", "warn", "the last uptime proof was sent %s ago (later than expected)" % fmt_duration(age)))
            else:
                checks.append(Check("uptime_proof", "Uptime proof", "ok", "sent %s ago" % fmt_duration(age)))

        if info.admin:
            checks.extend(self._check_service_ping("storage", "Storage server", info.last_storage_ping, info, now))
            checks.extend(self._check_service_ping("belnet", "Belnet", info.last_belnet_ping, info, now))
        return checks

    def _check_service_ping(self, key: str, title: str, last_ping: Optional[int], info: NodeInfo, now: float) -> List[Check]:
        if last_ping is None:
            return []
        limits = self.limits
        if last_ping <= 0:
            uptime = max(0.0, now - info.start_time) if info.start_time else limits.service_ping_crit_after
            if uptime < limits.service_ping_warn_after:
                return [Check(key, title, "ok", "waiting for its first ping (the daemon started %s ago)" % fmt_duration(uptime))]
            status = "crit" if uptime >= limits.service_ping_crit_after else "warn"
            return [Check(key, "%s is silent" % title, status, "no ping from it since the daemon started %s ago. Is it running?" % fmt_duration(uptime),
                          advice="Without its pings the daemon sends no uptime proofs.")]
        age = max(0.0, now - last_ping)
        if age >= limits.service_ping_crit_after:
            return [Check(key, "%s is silent" % title, "crit", "it has not pinged the daemon for %s." % fmt_duration(age),
                          advice="Without its pings the daemon sends no uptime proofs.")]
        if age >= limits.service_ping_warn_after:
            return [Check(key, title, "warn", "last pinged the daemon %s ago" % fmt_duration(age))]
        return [Check(key, title, "ok", "pinged %s ago" % fmt_duration(age))]

    def _check_network_view(self, info: Optional[NodeInfo], now: float) -> Optional[Check]:
        """What the rest of the network knows about this master node (works even while the local RPC is silent)."""
        if self.reference is None or not self.mn_pubkey or not self.was_registered:
            return None
        title = "Seen by the network"
        view = self.reference.master_node_view(self.node.name, now)
        if view is None:
            return Check("network_view", title, "unknown", "no fresh answer from a reference node")
        if not view.get("found"):
            return Check("network_view", title, "unknown", "the reference node does not list this master node (it may be behind)")
        nettype = info.nettype if info is not None else (self.last_info.nettype if self.last_info else "mainnet")
        warn_after, crit_after, validity = self._proof_limits(nettype)
        last = float(view.get("last_uptime_proof") or 0.0)
        if last <= 0:
            return Check("network_view", title, "unknown", "the reference node has no uptime proof recorded for this node")
        age = max(0.0, now - last)
        if age >= crit_after:
            return Check(
                "network_view", "Network is not receiving proofs", "crit",
                "a reference node last received an uptime proof from this node %s ago. The network treats it as down after %s." % (fmt_duration(age), fmt_duration(validity)),
            )
        if age >= warn_after:
            return Check("network_view", title, "warn", "a reference node last received an uptime proof %s ago (later than expected)" % fmt_duration(age))
        return Check("network_view", title, "ok", "a reference node received an uptime proof %s ago" % fmt_duration(age))

    def _check_disk(self, info: Optional[NodeInfo]) -> Optional[Check]:
        free: Optional[int] = info.free_space if info is not None else None
        if free is None and self.node.data_dir:
            free = self.disk_free(self.node.data_dir)
        if free is None:
            return None
        if free < self.limits.disk_crit_below:
            return Check("disk", "Disk almost full", "crit", "only %s free where the blockchain is stored." % fmt_bytes(free),
                         advice="A full disk stops the daemon. Free space or grow the volume.")
        if free < self.limits.disk_warn_below:
            return Check("disk", "Disk space", "warn", "%s free where the blockchain is stored" % fmt_bytes(free))
        return Check("disk", "Disk space", "ok", "%s free" % fmt_bytes(free))

    def _derive_state(self, info: Optional[NodeInfo], probe: RpcResult, proc: ProcessInfo, grace_left: float, checks: List[Check]) -> str:
        if proc.state == NOT_RUNNING:
            return STATE_DOWN
        if info is None:
            alive = proc.state == RUNNING or self.node.process_mode == "none"
            if alive and grace_left > 0:
                return STATE_STARTING
            rpc_check = checks[0]
            if probe.unresponsive:
                return STATE_WEDGED if rpc_check.status == "crit" and alive else STATE_UNRESPONSIVE
            return STATE_CRITICAL if rpc_check.status == "crit" else STATE_DEGRADED
        worst = max((SEVERITY_RANK.get(check.status, 0) for check in checks), default=0)
        if worst >= 2:
            return STATE_CRITICAL
        if worst == 1:
            return STATE_DEGRADED
        return STATE_HEALTHY

    def _set_state(self, new_state: str, now: float) -> None:
        if new_state != self.state:
            log.info("Node %s: %s -> %s", self.node.name, self.state, new_state)
            self.state = new_state
            self.state_since = now

    # ------------------------------------------------------------------ #
    # Restart
    # ------------------------------------------------------------------ #

    def _recent_restarts(self, now: float) -> List[float]:
        self.restart_history = [ts for ts in self.restart_history if 0 <= now - ts < self.limits.restart_window]
        return self.restart_history

    def _plan(self, kind: str, grace_left: float, paused_until: Optional[float], now: float) -> Tuple[bool, str]:
        """Decide whether to restart for this kind of problem, and explain the decision."""
        node = self.node
        if self.observe_only:
            return False, self._by_hand("Restart it by hand")
        enabled = {"wedge": node.auto_restart, "down": node.restart_when_down, "stall": node.restart_on_stall}[kind]
        if not enabled:
            setting = {"wedge": "auto_restart", "down": "restart_when_down", "stall": "restart_on_stall"}[kind]
            return False, "The watchdog will not restart it (%s is off). %s" % (setting, self._by_hand("Restart it by hand"))
        if paused_until is not None:
            return False, "The watchdog is paused until %s, so it is leaving the node alone." % fmt_utc(paused_until)
        if not self.armed:
            return False, (
                "The watchdog has never had an answer from %s, so it will not restart anything in case that address is wrong. "
                "Check rpc_url. %s" % (node.rpc.display, self._by_hand("If the daemon really is hung, restart it by hand"))
            )
        if grace_left > 0:
            return False, "Waiting %s for the last restart to take effect before trying again." % fmt_duration(grace_left)
        recent = self._recent_restarts(now)
        if len(recent) >= self.limits.max_restarts:
            free_at = min(recent) + self.limits.restart_window
            if not self.limit_alerted:
                self.limit_alerted = True
                message = "Restart limit reached: %d restarts in the last %s did not fix it. The watchdog will not try again before %s. Manual action is needed." % (
                    len(recent), fmt_duration(self.limits.restart_window), fmt_utc(free_at),
                )
                self._event("crit", "restart_limit", message, now)
                if paused_until is None:
                    self.dispatcher.submit(Alert("crit", "Restart limit reached", message, node.name, "restart_limit", now))
            return False, "Restart limit reached (%d in %s). %s" % (len(recent), fmt_duration(self.limits.restart_window), self._by_hand("Manual action is needed"))
        return True, "Auto-restart is on: restarting it now (restart %d of %d allowed per %s)." % (
            len(recent) + 1, self.limits.max_restarts, fmt_duration(self.limits.restart_window),
        )

    def _restart(self, kind: str, proc: ProcessInfo, checks: List[Check], info: Optional[NodeInfo], paused_until: Optional[float], now: float) -> None:
        node = self.node
        why = {"wedge": "the daemon is hung", "down": "the daemon is not running", "stall": "the sync is stuck"}[kind]
        self._set_state(STATE_RESTARTING, now)
        self.snapshot = self._build_snapshot(checks, info, proc, paused_until, 0.0, now, self._last_probe)
        self._event("crit", "restart", "Restarting the node because %s" % why, now)

        bundle = None
        if kind in ("wedge", "stall") and self.diagnostics is not None:
            bundle = self.diagnostics.capture(
                node, proc.pid,
                {
                    "reason": kind,
                    "silent_since": fmt_utc(self.unresp_since_wall) if self.unresp_since_wall else "",
                    "failed_probes": self.unresp_count,
                    "last_answer": fmt_utc(self.last_ok_wall) if self.last_ok_wall else "",
                    "last_height": self.last_ok_height,
                    "process_age_seconds": round(proc.age, 1) if proc.age is not None else None,
                    "process_detail": proc.detail,
                },
            )
            if bundle is not None:
                self._event("info", "diagnostics", "Saved evidence to %s (%s)" % (bundle["path"], describe_threads(bundle["threads"])), self.clock.time())

        # Count the attempt before running it: if the watchdog dies mid-restart,
        # the attempt must still count against the limit.
        self.restart_history.append(now)
        self._persist()
        self.store.save()

        result = self.runner(list(node.restart_command), self.limits.restart_timeout)
        finished = self.clock.time()
        self.last_restart_mono = self.clock.monotonic()
        self.last_restart_wall = finished
        self.last_restart_ok = result.ok
        used = len(self._recent_restarts(finished))
        evidence = "\nEvidence saved on the node: %s" % bundle["path"] if bundle else ""
        if result.ok:
            message = "The restart command finished in %s. Waiting for the daemon to come back (restart %d of %d)." % (
                fmt_duration(result.duration), used, self.limits.max_restarts,
            )
            self._event("info", "restart_done", message, finished)
            self.dispatcher.submit(Alert("info", "Restarted the node (%s)" % why, message + evidence, node.name, "restart", finished))
        else:
            message = "The restart command failed: %s. Manual action is needed." % result.describe_failure()
            self._event("crit", "restart_failed", message, finished)
            self.dispatcher.submit(Alert("crit", "Restart failed", message + evidence, node.name, "restart", finished))
        self._persist()
        self.store.save()

    # ------------------------------------------------------------------ #
    # Output
    # ------------------------------------------------------------------ #

    def _event(self, level: str, kind: str, message: str, ts: float) -> None:
        self.store.add_event(self.node.name, level, kind, message, ts)
        log.log(logging.WARNING if level in ("crit", "warn") else logging.INFO, "Node %s: %s", self.node.name, message)

    def _persist(self) -> None:
        self.store.put_node(
            self.node.name,
            {
                "rpc_fingerprint": self._fingerprint,
                "armed": self.armed,
                "restart_history": self.restart_history,
                "was_registered": self.was_registered,
                "deregistered_at": self.deregistered_at,
                "unlock_height_seen": self.unlock_height_seen,
                "mn_pubkey": self.mn_pubkey,
                "last_ok_wall": self.last_ok_wall,
                "last_ok_height": self.last_ok_height,
                "alerts": self.tracker.export(),
            },
        )

    def _build_snapshot(
        self,
        checks: List[Check],
        info: Optional[NodeInfo],
        proc: ProcessInfo,
        paused_until: Optional[float],
        grace_left: float,
        now: float,
        probe: Optional[RpcResult] = None,
    ) -> Dict[str, Any]:
        node = self.node
        shown = info or self.last_info
        network_height = None
        if shown is not None:
            network_height = self._network_height(shown)[0]
        recent = self._recent_restarts(now)
        restart_possible = node.auto_restart or node.restart_when_down or node.restart_on_stall
        return {
            "name": node.name,
            "unit": node.unit,
            "rpc_address": node.rpc.display,
            "state": self.state,
            "state_since": self.state_since,
            "checked_at": now,
            "paused_until": paused_until,
            "rpc": {
                "outcome": probe.outcome if probe else "",
                "latency_ms": round(probe.latency * 1000.0, 1) if probe else None,
                "error": probe.error if probe else "",
                "last_ok": self.last_ok_wall,
            },
            "info": shown.to_public() if shown else None,
            "info_is_stale": info is None and shown is not None,
            "network_height": network_height,
            "process": proc.to_public(),
            "master_node": self.last_mn.to_public() if self.last_mn else None,
            "checks": [check.to_public() for check in checks],
            "protection": {
                "auto_restart": node.auto_restart,
                "restart_when_down": node.restart_when_down,
                "restart_on_stall": node.restart_on_stall,
                "any_restart": restart_possible,
                "armed": self.armed,
                "restarts_used": len(recent),
                "max_restarts": self.limits.max_restarts,
                "restart_window": self.limits.restart_window,
                "next_slot_at": (min(recent) + self.limits.restart_window) if len(recent) >= self.limits.max_restarts else None,
                "grace_left": round(grace_left, 1),
                "last_restart": self.last_restart_wall,
                "last_restart_ok": self.last_restart_ok,
                "wedge_after": self.limits.wedge_after,
            },
            "history": [[round(ts, 1), outcome, latency] for ts, outcome, latency in self.history],
        }
