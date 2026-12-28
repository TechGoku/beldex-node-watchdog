"""The decision logic: when the watchdog alerts, and when it is allowed to restart."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List, Optional

from beldex_watchdog.config import load_config
from beldex_watchdog.engine import NodeMonitor
from beldex_watchdog.state import MemoryStore, PauseControl, StateStore

from .helpers import (
    CollectingDispatcher, FakeClock, FakeInspector, FakeRunner, ScriptedProber, TempDirMixin, make_config, mn_reply,
)

RESTART = "restart_command = /bin/sh -c true"


class FakeReference:
    def __init__(self) -> None:
        self.height: Optional[int] = None
        self.views: Dict[str, Dict[str, Any]] = {}
        self.watched: Dict[str, str] = {}

    def watch(self, node: str, pubkey: str) -> None:
        self.watched[node] = pubkey

    def height_view(self, now: float) -> Optional[Dict[str, Any]]:
        if self.height is None:
            return None
        return {"height": self.height, "nettype": "mainnet", "checked_at": now, "source": "ref"}

    def master_node_view(self, node: str, now: float) -> Optional[Dict[str, Any]]:
        return self.views.get(node)


class FakeDiagnostics:
    def __init__(self) -> None:
        self.calls: List[Any] = []

    def capture(self, node: Any, pid: Any, context: Any) -> Dict[str, Any]:
        self.calls.append((node.name, pid, context))
        return {"path": "/var/lib/beldex-watchdog/diagnostics/main-x", "threads": {"threads": 32, "states": {"S": 31, "R": 1}}}


class EngineCase(TempDirMixin, unittest.TestCase):
    def build(self, node: str = "", thresholds: str = "", alerts: str = "", extra: str = "", **kwargs: Any) -> NodeMonitor:
        self.config = make_config(self.tmp, node=node, thresholds=thresholds, alerts=alerts, extra=extra)
        if not hasattr(self, "clock"):
            self.clock = FakeClock()
            self.prober = ScriptedProber()
            self.inspector = FakeInspector()
            self.runner = FakeRunner(self.clock)
            self.dispatcher = CollectingDispatcher()
        self.store = StateStore(self.config.watchdog.state_dir)
        self.store.load()
        self.pause = PauseControl(self.config.watchdog.state_dir)
        self.monitor = NodeMonitor(
            self.config.nodes[0], self.config, self.store, self.dispatcher, self.pause,
            prober=self.prober, inspector=self.inspector, runner=self.runner, clock=self.clock, **kwargs,
        )
        return self.monitor

    def step(self, count: int = 1, seconds: float = 30.0) -> None:
        for _ in range(count):
            self.monitor.tick()
            self.clock.advance(seconds)

    def check(self, key: str) -> Any:
        for item in self.monitor.snapshot["checks"]:
            if item["key"] == key:
                return item
        self.fail("no check called %s in %s" % (key, [c["key"] for c in self.monitor.snapshot["checks"]]))

    def assert_no_restart(self) -> None:
        self.assertEqual(self.runner.calls, [], "the watchdog ran a restart command it should not have run")


class HangDetection(EngineCase):
    def test_a_healthy_node_causes_no_alert_and_no_action(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step(5)
        self.assertEqual(self.monitor.state, "healthy")
        self.assertEqual(self.dispatcher.alerts, [])
        self.assert_no_restart()
        self.assertTrue(self.monitor.armed)

    def test_a_hang_is_restarted_only_after_it_is_confirmed(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART, diagnostics=FakeDiagnostics())
        self.step()
        self.prober.timeout()
        # 3 minutes of silence = the probe at 0s plus six more, 30s apart.
        self.step(6)
        self.assert_no_restart()
        self.assertEqual(self.monitor.state, "unresponsive")
        self.assertEqual(self.dispatcher.alerts, [], "no alert before the hang is confirmed")
        self.step()
        self.assertEqual(self.runner.calls, [["/bin/sh", "-c", "true"]])
        self.assertEqual(self.dispatcher.severities(), ["crit", "info"])
        self.assertEqual(self.dispatcher.titles()[0], "Not responding (hung)")
        self.assertIn("restarting it now", self.dispatcher.alerts[0].body)
        self.assertIn("Evidence saved", self.dispatcher.alerts[1].body)

    def test_recovery_is_announced_once_the_node_answers_again(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.timeout()
        self.step(7)
        self.prober.ok(6_000_010)
        self.inspector.running(age=20)
        self.step(2)
        self.assertEqual(self.monitor.state, "healthy")
        last = self.dispatcher.alerts[-1]
        self.assertEqual((last.severity, last.title), ("ok", "RPC: back to normal"))
        self.assertIn("The problem lasted", last.body)
        self.assertEqual(len(self.runner.calls), 1)

    def test_with_auto_restart_off_it_alerts_and_explains_how_to_restart(self) -> None:
        self.build()
        self.step()
        self.prober.timeout()
        self.step(8)
        self.assert_no_restart()
        self.assertEqual(self.monitor.state, "wedged")
        self.assertEqual(self.dispatcher.severities(), ["crit"])
        self.assertIn("auto_restart is off", self.dispatcher.alerts[0].body)
        self.assertIn("Restart it by hand: systemctl --no-ask-password restart -- beldex-node.service", self.dispatcher.alerts[0].body)

    def test_it_never_restarts_a_node_whose_rpc_has_never_answered(self) -> None:
        # A wrong rpc_url looks exactly like a hang. Without one earlier answer there is no proof the address is right.
        self.build(node="auto_restart = yes\n" + RESTART)
        self.inspector.running(age=7200)
        self.prober.refused()
        self.step(30)
        self.assert_no_restart()
        self.assertFalse(self.monitor.armed)
        self.assertIn("has never had an answer", self.check("rpc")["advice"])

    def test_a_starting_daemon_is_not_treated_as_hung(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.refused()
        for age in range(0, 570, 30):  # younger than startup_grace (10m) the whole time
            self.inspector.running(age=float(age))
            self.step()
        self.assert_no_restart()
        self.assertEqual(self.monitor.state, "starting")
        self.assertEqual(self.dispatcher.alerts, [])

    def test_an_error_reply_is_not_a_hang(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.error("HTTP status 500")
        self.step(20)
        self.assert_no_restart()
        self.assertEqual(self.monitor.state, "critical")
        self.assertEqual(self.dispatcher.severities(), ["crit"])
        self.assertIn("answers, but with an error", self.dispatcher.alerts[0].body)

    def test_one_answer_in_between_resets_the_count(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.timeout()
        self.step(5)
        self.prober.error()  # it spoke: not frozen
        self.step()
        self.prober.timeout()
        self.step(5)
        self.assert_no_restart()

    def test_it_does_not_restart_when_it_cannot_see_the_process(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.timeout()
        self.inspector.unknown("systemctl failed: timed out")
        self.step(10)
        self.assert_no_restart()
        self.assertEqual(self.dispatcher.severities()[0], "crit")
        self.assertIn("cannot tell whether the process is running", self.dispatcher.alerts[0].body)


class RestartSafety(EngineCase):
    LIMITS = "startup_grace = 60s\nmax_restarts = 2\nrestart_window = 1h"

    def wedge_forever(self) -> None:
        self.step()
        self.prober.timeout()
        self.runner.on_run = lambda: self.inspector.running(age=0.0)  # a restart gives a new, young process

    def run_for(self, seconds: float) -> None:
        end = self.clock.mono + seconds
        while self.clock.mono < end:
            if self.inspector.info.age is not None:
                self.inspector.info.age += 30.0
            self.step()

    def test_it_stops_after_the_restart_limit_and_says_so_once(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART, thresholds=self.LIMITS)
        self.wedge_forever()
        self.run_for(1800)
        self.assertEqual(len(self.runner.calls), 2)
        limit_alerts = [a for a in self.dispatcher.alerts if a.title == "Restart limit reached"]
        self.assertEqual(len(limit_alerts), 1)
        self.assertIn("Manual action is needed", limit_alerts[0].body)
        self.assertEqual(self.monitor.snapshot["protection"]["restarts_used"], 2)

    def test_restarts_become_possible_again_when_the_window_has_passed(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART, thresholds=self.LIMITS)
        self.wedge_forever()
        self.run_for(1800)
        self.assertEqual(len(self.runner.calls), 2)
        self.run_for(3600)
        self.assertGreaterEqual(len(self.runner.calls), 3)

    def test_two_restart_attempts_are_never_closer_than_the_startup_grace(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART, thresholds="startup_grace = 10m\nmax_restarts = 5")
        self.wedge_forever()
        stamps: List[float] = []
        self.runner.on_run = lambda: (stamps.append(self.clock.mono), self.inspector.running(age=0.0))
        self.run_for(3600)
        self.assertGreaterEqual(len(stamps), 2)
        for earlier, later in zip(stamps, stamps[1:]):
            self.assertGreaterEqual(later - earlier, 600.0)

    def test_a_failed_restart_command_is_reported(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.prober.timeout()
        self.runner.succeed = False
        self.step(7)
        self.assertEqual(self.dispatcher.titles()[-1], "Restart failed")
        self.assertEqual(self.dispatcher.severities()[-1], "crit")
        self.assertIn("exit code 1", self.dispatcher.alerts[-1].body)

    def test_the_limit_survives_a_restart_of_the_watchdog_itself(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART, thresholds=self.LIMITS)
        self.wedge_forever()
        self.run_for(1800)
        self.assertEqual(len(self.runner.calls), 2)
        self.store.save(force=True)
        self.build(node="auto_restart = yes\n" + RESTART, thresholds=self.LIMITS)  # a brand new monitor, same state dir
        self.assertTrue(self.monitor.armed)
        self.run_for(900)
        self.assertEqual(len(self.runner.calls), 2, "the new watchdog process must remember the two restarts")

    def test_changing_the_rpc_address_disarms(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.store.save(force=True)
        with open(self.config.path, encoding="utf-8") as handle:
            text = handle.read().replace("127.0.0.1:19091", "127.0.0.1:19999")
        with open(self.config.path, "w", encoding="utf-8") as handle:
            handle.write(text)
        config = load_config(self.config.path)
        monitor = NodeMonitor(config.nodes[0], config, self.store, self.dispatcher, self.pause, prober=self.prober,
                              inspector=self.inspector, runner=self.runner, clock=self.clock)
        self.assertFalse(monitor.armed)

    def test_evidence_is_captured_before_the_restart(self) -> None:
        diagnostics = FakeDiagnostics()
        self.build(node="auto_restart = yes\n" + RESTART, diagnostics=diagnostics)
        self.step()
        self.prober.timeout()
        order: List[str] = []
        original = diagnostics.capture
        diagnostics.capture = lambda *a: (order.append("evidence"), original(*a))[1]  # type: ignore[method-assign]
        self.runner.on_run = lambda: order.append("restart")
        self.step(7)
        self.assertEqual(order, ["evidence", "restart"])
        self.assertEqual(diagnostics.calls[0][1], 4242)


class StoppedDaemon(EngineCase):
    def test_a_stopped_daemon_is_reported_but_left_alone_by_default(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.inspector.stopped("inactive (dead)")
        self.prober.refused()
        self.step(4)
        self.assertEqual(self.monitor.state, "down")
        self.assertEqual(self.dispatcher.alerts, [], "no alert before down_after")
        self.step(2)
        self.assert_no_restart()
        self.assertEqual(self.dispatcher.titles(), ["Daemon is not running"])
        self.assertIn("restart_when_down is off", self.dispatcher.alerts[0].body)

    def test_restart_when_down_starts_it_again(self) -> None:
        self.build(node="restart_when_down = yes\n" + RESTART)
        self.step()
        self.inspector.stopped("failed (Result: exit-code)")
        self.prober.refused()
        self.step(6)
        self.assertEqual(len(self.runner.calls), 1)


class Pausing(EngineCase):
    def test_a_paused_node_gets_no_alerts_and_no_restart(self) -> None:
        self.build(node="auto_restart = yes\n" + RESTART)
        self.step()
        self.pause.set("main", self.clock.time() + 3600)
        self.prober.timeout()
        self.step(20)
        self.assert_no_restart()
        self.assertEqual(self.dispatcher.alerts, [])
        self.assertIsNotNone(self.monitor.snapshot["paused_until"])
        self.assertIn("paused", self.check("rpc")["advice"])

    def test_a_problem_that_outlives_the_pause_is_announced_when_it_ends(self) -> None:
        self.build()
        self.step()
        self.pause.set("main", self.clock.time() + 600)
        self.prober.timeout()
        self.step(10)
        self.assertEqual(self.dispatcher.alerts, [])
        self.clock.advance(600)
        self.step()
        self.assertEqual(self.dispatcher.severities(), ["crit"])


class SyncChecks(EngineCase):
    def test_a_chain_that_stops_advancing_warns_then_turns_critical(self) -> None:
        self.build()
        self.step(9)  # 4 minutes at the same height
        self.assertEqual(self.check("sync")["status"], "ok")
        self.step(3)
        self.assertEqual(self.check("sync")["status"], "warn")
        self.step(21)
        self.assertEqual(self.check("sync")["status"], "crit")
        self.assertEqual(self.dispatcher.severities(), ["warn", "crit"])
        self.assert_no_restart()

    def test_an_advancing_chain_is_fine(self) -> None:
        self.build()
        for height in range(6_000_000, 6_000_060):
            self.prober.ok(height)
            self.step()
        self.assertEqual(self.check("sync")["status"], "ok")
        self.assertEqual(self.dispatcher.alerts, [])

    def test_catching_up_only_alerts_when_it_takes_long(self) -> None:
        self.build()
        height = 6_000_000
        for _ in range(20):
            height += 5
            self.prober.ok(height, target_height=height + 4000)
            self.step()
        self.assertEqual(self.check("sync")["status"], "warn")
        self.assertIn("catching up", self.check("sync")["summary"])
        self.assertEqual(self.dispatcher.alerts, [])
        for _ in range(20):
            height += 5
            self.prober.ok(height, target_height=height + 4000)
            self.step()
        self.assertEqual(self.dispatcher.severities(), ["warn"])

    def test_a_stall_shared_by_the_reference_node_is_a_network_stall(self) -> None:
        reference = FakeReference()
        reference.height = 6_000_000
        self.build(reference=reference)
        self.step(40)
        self.assertEqual(self.check("sync")["status"], "warn")
        self.assertIn("whole network looks stalled", self.check("sync")["summary"])

    def test_restart_on_stall_needs_proof_that_the_network_moved_on(self) -> None:
        reference = FakeReference()
        self.build(node="restart_on_stall = yes\n" + RESTART, extra="[reference]\nrpc_urls = http://127.0.0.1:1\n", reference=reference)
        reference.height = 6_000_000
        self.step(40)
        self.assert_no_restart()  # reference at the same height: restarting would not help
        reference.height = 6_000_500
        self.step(2)
        self.assertEqual(len(self.runner.calls), 1)


class MasterNodeChecks(EngineCase):
    def mn(self, **extra: Any) -> None:
        self.prober.ok(self.height, master_node=True, last_storage_server_ping=int(self.clock.time()) - 5,
                       last_belnet_ping=int(self.clock.time()) - 5, **self.info_extra)
        self.prober.master_node(mn_reply(self.clock.time(), **extra))

    def setUp(self) -> None:
        super().setUp()
        self.height = 6_000_000
        self.info_extra: Dict[str, Any] = {}

    def advance(self, count: int = 1, **extra: Any) -> None:
        for _ in range(count):
            self.height += 1
            self.mn(**extra)
            self.step()

    def test_an_active_master_node_is_healthy(self) -> None:
        self.build()
        self.advance(3)
        self.assertEqual(self.monitor.state, "healthy")
        self.assertEqual(self.check("master_node")["status"], "ok")
        self.assertEqual(self.check("uptime_proof")["status"], "ok")
        self.assertEqual(self.check("storage")["status"], "ok")
        self.assertEqual(self.dispatcher.alerts, [])

    def test_a_decommission_is_critical_and_names_the_reason(self) -> None:
        self.build()
        self.advance(2)
        self.advance(1, active=False, state_height=5_999_990, earned_downtime_blocks=300, last_decommission_reason_consensus_all=0x09)
        alert = self.dispatcher.alerts[0]
        self.assertEqual((alert.severity, alert.title), ("crit", "Master node decommissioned"))
        self.assertIn("missed uptime proofs, storage server unreachable", alert.body)
        self.assertIn("deregistered in about 2h 30m", alert.body)
        self.advance(2)
        self.assertEqual(self.dispatcher.titles()[-1], "Master node: back to normal")

    def test_a_deregistration_is_critical(self) -> None:
        self.build()
        self.advance(2)
        self.height += 1
        self.prober.ok(self.height, master_node=True)
        self.prober.master_node({"status": "OK", "master_node_state": {"master_node_pubkey": "ab" * 32, "public_ip": "203.0.113.5"}})
        self.step()
        self.assertEqual(self.dispatcher.titles(), ["Master node deregistered"])
        self.assertEqual(self.dispatcher.severities(), ["crit"])

    def test_leaving_the_list_after_a_requested_unlock_is_expected(self) -> None:
        self.build()
        self.advance(2, requested_unlock_height=6_000_004)
        self.height = 6_000_010
        self.prober.ok(self.height, master_node=True)
        self.prober.master_node({"status": "OK", "master_node_state": {"master_node_pubkey": "ab" * 32}})
        self.step(3)
        self.assertEqual(self.dispatcher.alerts, [])
        self.assertIn("stake unlock completed", self.check("master_node")["summary"])

    def test_an_old_uptime_proof_warns_then_turns_critical(self) -> None:
        self.build()
        now = int(self.clock.time())
        self.advance(1, last_uptime_proof=now - 4600)  # past 75 minutes
        self.assertEqual(self.check("uptime_proof")["status"], "warn")
        self.advance(1, last_uptime_proof=now - 6400)  # past 105 minutes
        self.assertEqual(self.check("uptime_proof")["status"], "crit")
        self.assertEqual(self.dispatcher.severities(), ["warn", "crit"])

    def test_proof_limits_follow_the_network_type(self) -> None:
        self.build()
        self.info_extra = {"nettype": "testnet"}
        now = int(self.clock.time())
        self.advance(1, last_uptime_proof=now - 700)   # under 12.5 minutes: fine on testnet
        self.assertEqual(self.check("uptime_proof")["status"], "ok")
        self.advance(1, last_uptime_proof=now - 1100)  # past 17.6 minutes: critical on testnet
        self.assertEqual(self.check("uptime_proof")["status"], "crit")

    def test_a_silent_storage_server_is_noticed(self) -> None:
        self.build()
        now = int(self.clock.time())
        self.prober.ok(self.height, master_node=True, last_storage_server_ping=now - 400, last_belnet_ping=now - 5)
        self.prober.master_node(mn_reply(self.clock.time()))
        self.step()
        self.assertEqual(self.check("storage")["status"], "warn")
        self.assertEqual(self.check("belnet")["status"], "ok")
        self.prober.ok(self.height + 1, master_node=True, last_storage_server_ping=now - 2000, last_belnet_ping=now - 5)
        self.step()
        self.assertEqual(self.check("storage")["status"], "crit")

    def test_the_network_view_is_checked_even_while_the_local_rpc_is_silent(self) -> None:
        reference = FakeReference()
        self.build(reference=reference)
        self.advance(2)
        self.assertEqual(reference.watched, {"main": "ab" * 32})
        reference.views["main"] = {"found": True, "last_uptime_proof": self.clock.time() - 7000, "checked_at": self.clock.time()}
        self.prober.timeout()
        self.step()
        self.assertEqual(self.check("network_view")["status"], "crit")


class ResourceChecks(EngineCase):
    def test_disk_space_thresholds(self) -> None:
        self.build()
        self.prober.ok(free_space=50 * 1024**3)
        self.step()
        self.assertEqual(self.check("disk")["status"], "ok")
        self.prober.ok(6_000_001, free_space=5 * 1024**3)
        self.step()
        self.assertEqual(self.check("disk")["status"], "warn")
        self.prober.ok(6_000_002, free_space=1024**3)
        self.step()
        self.assertEqual(self.check("disk")["status"], "crit")

    def test_no_peers_turns_critical_only_when_it_lasts(self) -> None:
        self.build()
        height = 6_000_000
        for _ in range(3):
            height += 1
            self.prober.ok(height, outgoing_connections_count=0, incoming_connections_count=0)
            self.step()
        self.assertEqual(self.check("peers")["status"], "warn")
        self.assertEqual(self.dispatcher.alerts, [])
        for _ in range(10):
            height += 1
            self.prober.ok(height, outgoing_connections_count=0, incoming_connections_count=0)
            self.step()
        self.assertEqual(self.check("peers")["status"], "crit")
        self.assertEqual(self.dispatcher.severities(), ["crit"])


class Bookkeeping(EngineCase):
    def test_every_alert_also_becomes_an_event(self) -> None:
        self.build()
        self.step()
        self.prober.timeout()
        self.step(8)
        kinds = [event["kind"] for event in self.store.events()]
        self.assertIn("alert", kinds)
        self.assertTrue(any("Not responding" in event["message"] for event in self.store.events()))

    def test_the_snapshot_holds_no_secrets_and_is_json(self) -> None:
        import json
        self.build(extra="[telegram]\nbot_token = 123456789:" + "A" * 35 + "\nchat_id = 42\n")
        self.step(2)
        text = json.dumps(self.monitor.snapshot)
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAA", text)

    def test_observe_only_touches_nothing(self) -> None:
        config = make_config(self.tmp, node="auto_restart = yes\n" + RESTART)
        clock, prober, inspector, runner = FakeClock(), ScriptedProber(), FakeInspector(), FakeRunner()
        dispatcher, store = CollectingDispatcher(), MemoryStore()
        prober.timeout()
        monitor = NodeMonitor(config.nodes[0], config, store, dispatcher, PauseControl(config.watchdog.state_dir),
                              prober=prober, inspector=inspector, runner=runner, clock=clock, observe_only=True)
        for _ in range(20):
            monitor.tick()
            clock.advance(30)
        self.assertEqual(runner.calls, [])
        self.assertEqual(dispatcher.alerts, [])
        self.assertEqual(store.events(), [])


if __name__ == "__main__":
    unittest.main()
