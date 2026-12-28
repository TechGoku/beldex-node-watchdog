"""Alert delivery: what is sent where, that secrets stay secret, and that nothing is sent twice."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import time
import unittest
from typing import Any, List, Optional

from beldex_watchdog.alerts import (
    Alert, Channel, ChannelError, CheckAlertTracker, DiscordChannel, Dispatcher, RedactingFilter, Redactor,
    TelegramChannel, WebhookChannel, http_request, render_text, sentence,
)
from beldex_watchdog.config import AlertsConfig, Secret
from beldex_watchdog.engine import Check

from .helpers import LocalServer, reply

TOKEN = "123456789:" + "A" * 35


class Channels(unittest.TestCase):
    def serve(self, handler) -> LocalServer:
        server = LocalServer(handler)
        self.addCleanup(server.close)
        return server

    def test_telegram_sends_plain_text_to_the_bot_api(self) -> None:
        server = self.serve(lambda h: reply(h, body=b'{"ok": true}'))
        TelegramChannel(Secret(TOKEN), "-100123", api_base=server.url).send(Alert("crit", "t"), "hello <b>world</b>")
        request = server.requests[0]
        self.assertEqual(request["path"], "/bot%s/sendMessage" % TOKEN)
        body = json.loads(request["body"])
        self.assertEqual(body, {"chat_id": "-100123", "text": "hello <b>world</b>", "disable_web_page_preview": True})
        self.assertNotIn("parse_mode", body, "plain text: nothing in an alert can be read as markup")

    def test_telegram_errors_explain_themselves_without_the_token(self) -> None:
        server = self.serve(lambda h: reply(h, status=401, body=b'{"ok": false, "description": "Unauthorized"}'))
        with self.assertRaises(ChannelError) as caught:
            TelegramChannel(Secret(TOKEN), "1", api_base=server.url).send(Alert("crit", "t"), "x")
        self.assertTrue(caught.exception.permanent)
        self.assertIn("bot token", str(caught.exception))
        self.assertNotIn(TOKEN, str(caught.exception))

    def test_telegram_rate_limit_is_passed_on_as_a_retry_hint(self) -> None:
        server = self.serve(lambda h: reply(h, status=429, body=b'{"ok": false, "description": "Too Many Requests", "parameters": {"retry_after": 7}}'))
        with self.assertRaises(ChannelError) as caught:
            TelegramChannel(Secret(TOKEN), "1", api_base=server.url).send(Alert("crit", "t"), "x")
        self.assertFalse(caught.exception.permanent)
        self.assertEqual(caught.exception.retry_after, 7.0)

    def test_discord_cannot_ping_everyone(self) -> None:
        server = self.serve(lambda h: reply(h, status=204))
        DiscordChannel(Secret(server.url + "/api/webhooks/1/abc")).send(Alert("crit", "t"), "@everyone the node is down")
        body = json.loads(server.requests[0]["body"])
        self.assertEqual(body["allowed_mentions"], {"parse": []})
        self.assertEqual(body["content"], "@everyone the node is down")

    def test_webhook_body_is_signed(self) -> None:
        server = self.serve(lambda h: reply(h, status=200, body=b"ok"))
        alert = Alert("crit", "Not responding (hung)", "details", node="main", key="rpc", ts=1_800_000_000)
        WebhookChannel(Secret(server.url + "/hook"), Secret("s3cret-signing-key"), "host-1").send(alert, "text")
        request = server.requests[0]
        stamp = request["headers"]["X-Watchdog-Timestamp"]
        expected = hmac.new(b"s3cret-signing-key", stamp.encode() + b"." + request["body"], hashlib.sha256).hexdigest()
        self.assertEqual(request["headers"]["X-Watchdog-Signature"], "sha256=" + expected)
        self.assertLess(abs(int(stamp) - time.time()), 30)
        payload = json.loads(request["body"])
        self.assertEqual((payload["severity"], payload["node"], payload["host"], payload["key"]), ("critical", "main", "host-1", "rpc"))

    def test_plain_http_to_another_machine_is_refused(self) -> None:
        with self.assertRaises(ChannelError) as caught:
            http_request("POST", "http://203.0.113.9/hook", body=b"{}")
        self.assertTrue(caught.exception.permanent)

    def test_redirects_are_not_followed(self) -> None:
        target = self.serve(lambda h: reply(h, body=b"stolen"))
        origin = self.serve(lambda h: reply(h, status=302, headers={"Location": target.url + "/elsewhere"}))
        status, _ = http_request("POST", origin.url + "/hook", body=b"{}")
        self.assertEqual(status, 302)
        self.assertEqual(target.requests, [], "a redirect must not carry the alert (or a token) to another address")

    def test_error_text_never_contains_the_url(self) -> None:
        secret_url = "http://127.0.0.1:9/api/webhooks/123/very-secret-token"
        with self.assertRaises(ChannelError) as caught:
            http_request("POST", secret_url, body=b"{}", timeout=1.0)
        self.assertNotIn("very-secret-token", str(caught.exception))


class Rendering(unittest.TestCase):
    def test_message_layout(self) -> None:
        text = render_text(Alert("crit", "Not responding (hung)", "No answer for 3m.\n→ Restarting it now.", node="main"), "mn-fra-1")
        self.assertEqual(text.split("\n")[0], "🔴 mn-fra-1 / main — Not responding (hung)")
        self.assertEqual(render_text(Alert("info", "Watchdog started"), "mn-fra-1"), "🔵 mn-fra-1 — Watchdog started")

    def test_sentences(self) -> None:
        self.assertEqual(sentence("answered in 3 ms"), "Answered in 3 ms.")
        self.assertEqual(sentence("Already fine."), "Already fine.")
        self.assertEqual(sentence(""), "")


class Redaction(unittest.TestCase):
    def test_secrets_are_scrubbed_from_log_messages_and_tracebacks(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(RedactingFilter(Redactor([TOKEN, "https://discord.com/api/webhooks/1/zzzzzzzz"])))
        logger = logging.getLogger("redaction-test")
        logger.handlers[:] = [handler]
        logger.propagate = False
        logger.setLevel(logging.DEBUG)
        logging.disable(logging.NOTSET)
        try:
            logger.warning("sending to %s", "https://api.telegram.org/bot%s/sendMessage" % TOKEN)
            try:
                raise RuntimeError("bad url https://discord.com/api/webhooks/1/zzzzzzzz")
            except RuntimeError:
                logger.exception("delivery failed")
        finally:
            logging.disable(logging.CRITICAL)
        output = stream.getvalue()
        self.assertNotIn(TOKEN, output)
        self.assertNotIn("zzzzzzzz", output)
        self.assertIn("[redacted]", output)
        self.assertIn("delivery failed", output)

    def test_short_strings_are_not_treated_as_secrets(self) -> None:
        self.assertEqual(Redactor(["42", ""]).redact("the answer is 42"), "the answer is 42")


class RecordingChannel(Channel):
    def __init__(self, name: str = "rec", failures: int = 0, permanent: bool = False) -> None:
        self.name = name
        self.failures = failures
        self.permanent = permanent
        self.texts: List[str] = []
        self.attempts = 0

    def send(self, alert: Alert, text: str) -> None:
        self.attempts += 1
        if self.failures > 0:
            self.failures -= 1
            raise ChannelError("temporary failure with token %s" % TOKEN, permanent=self.permanent)
        self.texts.append(text)


class Dispatching(unittest.TestCase):
    def run_dispatcher(self, channels: List[Channel], alerts: List[Alert], **kwargs: Any) -> Dispatcher:
        dispatcher = Dispatcher(channels, "host", retry_delays=(0.01, 0.01), redactor=Redactor([TOKEN]), **kwargs)
        dispatcher.start()
        for alert in alerts:
            dispatcher.submit(alert)
        dispatcher.close(5.0)
        return dispatcher

    def test_a_failed_delivery_is_retried(self) -> None:
        flaky = RecordingChannel(failures=2)
        dispatcher = self.run_dispatcher([flaky], [Alert("crit", "one")])
        self.assertEqual(flaky.attempts, 3)
        self.assertEqual(len(flaky.texts), 1)
        self.assertEqual((dispatcher.sent, dispatcher.failed), (1, 0))

    def test_a_permanent_failure_is_not_retried_and_does_not_block_other_channels(self) -> None:
        broken = RecordingChannel("broken", failures=5, permanent=True)
        working = RecordingChannel("working")
        dispatcher = self.run_dispatcher([broken, working], [Alert("crit", "one")])
        self.assertEqual(broken.attempts, 1)
        self.assertEqual(len(working.texts), 1)
        self.assertEqual(dispatcher.failed, 1)
        self.assertNotIn(TOKEN, dispatcher.last_error)
        self.assertIn("[redacted]", dispatcher.last_error)

    def test_the_rate_limit_holds_back_a_flood_and_says_so_later(self) -> None:
        channel = RecordingChannel()
        dispatcher = Dispatcher([channel], "host", max_per_hour=3)
        results = [dispatcher.submit(Alert("warn", "alert %d" % index)) for index in range(10)]
        self.assertEqual(results, [True] * 3 + [False] * 7)
        self.assertEqual(dispatcher.suppressed, 7)
        dispatcher.start()
        dispatcher.close(5.0)
        self.assertEqual(len(channel.texts), 3)
        self.assertIn("7 earlier alerts were held back", channel.texts[0])

    def test_send_now_reports_each_channel(self) -> None:
        dispatcher = Dispatcher([RecordingChannel("good"), RecordingChannel("bad", failures=1)], "host", redactor=Redactor([TOKEN]))
        results = dispatcher.send_now(Alert("info", "Test alert"))
        self.assertIsNone(results["good"])
        self.assertIn("[redacted]", results["bad"] or "")


def check(status: str, alert: bool = True, key: str = "rpc", since: Optional[float] = None) -> Check:
    return Check(key, "RPC", status, "no answer for 3m" if status != "ok" else "answered in 3 ms", "do something" if status == "crit" else "", alert, since)


class Tracking(unittest.TestCase):
    def tracker(self, **kwargs: Any) -> CheckAlertTracker:
        return CheckAlertTracker("main", AlertsConfig(**kwargs))

    def test_a_problem_is_announced_once(self) -> None:
        tracker = self.tracker()
        sent = [len(tracker.process([check("crit")], False, 100.0 + i)) for i in range(5)]
        self.assertEqual(sent, [1, 0, 0, 0, 0])

    def test_escalation_reminder_and_recovery(self) -> None:
        tracker = self.tracker(reminder_interval=3600.0, recover_after=2)
        self.assertEqual([a.severity for a in tracker.process([check("warn")], False, 0.0)], ["warn"])
        escalated = tracker.process([check("crit")], False, 60.0)
        self.assertEqual((escalated[0].severity, escalated[0].title), ("crit", "RPC (now critical)"))
        self.assertIn("→ do something", escalated[0].body)
        self.assertEqual(tracker.process([check("crit")], False, 1800.0), [])
        reminder = tracker.process([check("crit")], False, 3700.0)
        self.assertIn("still a problem after", reminder[0].title)
        self.assertEqual(tracker.process([check("ok")], False, 3730.0), [], "one good check is not yet a recovery")
        resolved = tracker.process([check("ok")], False, 3760.0)
        self.assertEqual((resolved[0].severity, resolved[0].title), ("ok", "RPC: back to normal"))
        self.assertIn("The problem lasted 1h 2m", resolved[0].body)
        self.assertEqual(tracker.process([check("ok")], False, 3790.0), [])

    def test_the_duration_counts_from_when_the_problem_really_began(self) -> None:
        tracker = self.tracker(recover_after=1)
        tracker.process([check("crit", since=1000.0)], False, 1180.0)
        resolved = tracker.process([check("ok")], False, 1300.0)
        self.assertIn("The problem lasted 5m", resolved[0].body)

    def test_unknown_neither_raises_nor_resolves(self) -> None:
        tracker = self.tracker(recover_after=1)
        tracker.process([check("crit")], False, 0.0)
        self.assertEqual(tracker.process([check("unknown")], False, 30.0), [])
        self.assertEqual(tracker.process([], False, 60.0), [], "a check that is missing is not a recovery either")
        self.assertEqual(len(tracker.process([check("ok")], False, 90.0)), 1)

    def test_checks_marked_as_not_alert_worthy_stay_quiet(self) -> None:
        tracker = self.tracker(recover_after=1)
        self.assertEqual(tracker.process([check("warn", alert=False)], False, 0.0), [])
        self.assertEqual(tracker.process([check("ok")], False, 30.0), [], "nothing was announced, so nothing is resolved")

    def test_min_severity_filters_warnings(self) -> None:
        tracker = self.tracker(min_severity="crit")
        self.assertEqual(tracker.process([check("warn")], False, 0.0), [])
        self.assertEqual(len(tracker.process([check("crit")], False, 30.0)), 1)

    def test_nothing_is_sent_while_paused_and_it_catches_up_after(self) -> None:
        tracker = self.tracker()
        self.assertEqual(tracker.process([check("crit")], True, 0.0), [])
        self.assertEqual(tracker.process([check("crit")], True, 30.0), [])
        self.assertEqual(len(tracker.process([check("crit")], False, 60.0)), 1)

    def test_state_survives_a_restart_of_the_watchdog(self) -> None:
        first = self.tracker()
        first.process([check("crit")], False, 0.0)
        second = CheckAlertTracker("main", AlertsConfig(), json.loads(json.dumps(first.export())))
        self.assertEqual(second.process([check("crit")], False, 30.0), [], "already announced before the restart")

    def test_damaged_saved_state_is_ignored(self) -> None:
        tracker = CheckAlertTracker("main", AlertsConfig(), {"rpc": "nonsense", "sync": {"status": "purple", "announced": 7}})
        self.assertEqual(len(tracker.process([check("crit")], False, 0.0)), 1)


if __name__ == "__main__":
    unittest.main()
