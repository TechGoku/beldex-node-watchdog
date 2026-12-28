"""The RPC probe: telling a hang from a stop from a bad answer, and distrusting replies."""

from __future__ import annotations

import json
import socket
import threading
import time
import unittest

from beldex_watchdog import rpc
from beldex_watchdog.config import parse_endpoint

from .helpers import LocalServer, info_reply, reply, rpc_result


def endpoint(port: int):
    return parse_endpoint("http://127.0.0.1:%d/json_rpc" % port)


class Outcomes(unittest.TestCase):
    def serve(self, handler) -> LocalServer:
        server = LocalServer(handler)
        self.addCleanup(server.close)
        return server

    def test_a_good_answer(self) -> None:
        server = self.serve(lambda h: reply(h, body=rpc_result(info_reply(123))))
        result = rpc.get_info(endpoint(server.port), 2.0)
        self.assertTrue(result.ok)
        self.assertEqual(rpc.parse_info(result.result).height, 123)
        sent = json.loads(server.requests[0]["body"])
        self.assertEqual((sent["method"], server.requests[0]["path"]), ("get_info", "/json_rpc"))

    def test_silence_after_connecting_is_a_timeout(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        server = self.serve(lambda h: release.wait(5))
        started = time.monotonic()
        result = rpc.get_info(endpoint(server.port), 0.4)
        self.assertEqual((result.outcome, result.phase), (rpc.OUTCOME_TIMEOUT, "response"))
        self.assertTrue(result.unresponsive)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_nothing_listening_is_refused(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        result = rpc.get_info(endpoint(port), 1.0)
        self.assertEqual((result.outcome, result.phase), (rpc.OUTCOME_REFUSED, "connect"))
        self.assertTrue(result.unresponsive)

    def test_an_http_error_is_an_answer_not_silence(self) -> None:
        server = self.serve(lambda h: reply(h, status=500, body=b"boom"))
        result = rpc.get_info(endpoint(server.port), 2.0)
        self.assertEqual(result.outcome, rpc.OUTCOME_ERROR)
        self.assertFalse(result.unresponsive)
        self.assertIn("500", result.error)

    def test_garbage_and_wrong_shapes_are_errors(self) -> None:
        for body in (b"<html>", b"[1,2,3]", b'{"result": 5}', b'{"id":"0"}', b"\xff\xfe"):
            with self.subTest(body=body):
                server = self.serve(lambda h, body=body: reply(h, body=body))
                self.assertEqual(rpc.get_info(endpoint(server.port), 2.0).outcome, rpc.OUTCOME_ERROR)

    def test_a_json_rpc_error_is_reported_cleanly(self) -> None:
        body = json.dumps({"error": {"code": -32601, "message": "Method not found\x1b[31m\nFAKE LOG LINE"}}).encode()
        server = self.serve(lambda h: reply(h, body=body))
        result = rpc.call(endpoint(server.port), "nope", timeout=2.0)
        self.assertEqual(result.outcome, rpc.OUTCOME_ERROR)
        self.assertNotIn("\x1b", result.error)
        self.assertNotIn("\n", result.error)

    def test_an_oversized_reply_is_cut_off(self) -> None:
        server = self.serve(lambda h: reply(h, body=b'{"result": {"pad": "' + b"x" * 200_000 + b'"}}'))
        result = rpc.call(endpoint(server.port), "get_info", timeout=3.0, max_bytes=50_000)
        self.assertEqual(result.outcome, rpc.OUTCOME_ERROR)
        self.assertIn("larger than", result.error)

    def test_a_reply_that_drips_in_slowly_still_hits_the_deadline(self) -> None:
        def drip(handler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Length", "1000")
            handler.end_headers()
            try:
                for _ in range(40):
                    handler.wfile.write(b"x")
                    handler.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass

        server = self.serve(drip)
        started = time.monotonic()
        result = rpc.get_info(endpoint(server.port), 0.6)
        self.assertEqual(result.outcome, rpc.OUTCOME_TIMEOUT)
        self.assertLess(time.monotonic() - started, 1.6, "each byte arrived in time, but the whole call must still be bounded")


class Parsing(unittest.TestCase):
    def test_wrong_types_are_dropped_not_trusted(self) -> None:
        info = rpc.parse_info(info_reply(100, free_space="lots", outgoing_connections_count=-5, master_node="yes", target=10**9))
        self.assertIsNone(info.free_space)
        self.assertIsNone(info.peers_out)
        self.assertIsNone(info.master_node)
        self.assertEqual(info.block_target, 30)

    def test_a_reply_without_a_usable_height_is_rejected(self) -> None:
        for bad in ({"status": "OK"}, info_reply(height="6000000"), info_reply(height=True), info_reply(height=-1), info_reply(status="BUSY")):
            with self.subTest(bad=str(bad)[:40]):
                with self.assertRaises(ValueError):
                    rpc.parse_info(bad)

    def test_text_from_the_daemon_is_cleaned(self) -> None:
        info = rpc.parse_info(info_reply(100, version="7.0.4\x1b[2J\nINFO fake", status_line="x" * 5000, nettype="moon"))
        self.assertNotIn("\x1b", info.version)
        self.assertNotIn("\n", info.version)
        self.assertLessEqual(len(info.status_line), 160)
        self.assertEqual(info.nettype, "mainnet")

    def test_public_rpc_replies_are_recognised_as_not_admin(self) -> None:
        public = {"status": "OK", "height": 6_053_064, "target_height": 6_052_752, "nettype": "mainnet", "version": "7", "target": 30}
        info = rpc.parse_info(public)
        self.assertFalse(info.admin)
        self.assertIsNone(info.master_node)
        self.assertIsNone(info.peers_out)

    def test_master_node_states(self) -> None:
        now = 1_800_000_000
        base = {"master_node_pubkey": "AB" * 32, "public_ip": "203.0.113.5", "registration_height": 5, "funded": True, "active": True,
                "last_uptime_proof": now, "earned_downtime_blocks": 100}
        active = rpc.parse_master_node_status({"status": "OK", "master_node_state": base})
        self.assertEqual((active.label, active.pubkey), ("active", "ab" * 32))
        decomm = rpc.parse_master_node_status({"status": "OK", "master_node_state": dict(base, active=False, last_decommission_reason_consensus_all=0x21)})
        self.assertEqual(decomm.label, "decommissioned")
        self.assertEqual(decomm.reasons, ["missed uptime proofs", "system clock too far off"])
        unfunded = rpc.parse_master_node_status({"status": "OK", "master_node_state": dict(base, funded=False, active=False)})
        self.assertEqual(unfunded.label, "awaiting contributions")
        unregistered = rpc.parse_master_node_status({"status": "OK", "master_node_state": {"master_node_pubkey": "ab" * 32}})
        self.assertEqual(unregistered.label, "not registered")
        self.assertFalse(rpc.parse_master_node_status({"status": "Not a master node"}).is_master_node)
        with self.assertRaises(ValueError):
            rpc.parse_master_node_status({"status": "OK"})

    def test_bad_keys_and_addresses_are_dropped(self) -> None:
        state = rpc.parse_master_node_entry({"master_node_pubkey": "zz" * 32, "public_ip": "999.1.1.1; rm -rf /", "funded": True,
                                             "master_node_version": [7, "0", 4], "decomm_reasons": {"all": ["uptime\x1b[1m", 5]}})
        self.assertEqual(state.pubkey, "")
        self.assertEqual(state.public_ip, "")
        self.assertEqual(state.version, "")
        self.assertEqual(state.reasons, ["uptime [1m"])


if __name__ == "__main__":
    unittest.main()
