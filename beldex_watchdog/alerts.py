"""Alert delivery: Telegram, Discord and a generic signed webhook.

Design points:
* Sending happens on its own thread with a queue, so a slow chat API can never
  delay detection or a restart.
* Credentials never appear in logs or error text: URLs holding a token are not
  logged, errors are built from status codes, and a redaction filter scrubs
  anything that slips through.
* HTTPS only (plain http is accepted for this machine itself, for testing),
  certificates verified, no redirects followed, no proxy from the environment.
* Text that came from the daemon is cleaned before it is sent, and Discord
  mentions are disabled, so a hostile reply cannot ping @everyone.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import logging
import queue
import socket
import ssl
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .config import SEVERITY_RANK, AlertsConfig, Config, Secret, parse_endpoint
from .util import clean_text, fmt_duration

log = logging.getLogger(__name__)

ICONS = {"crit": "🔴", "warn": "🟠", "ok": "✅", "info": "🔵"}
SEVERITY_WORDS = {"crit": "critical", "warn": "warning", "ok": "resolved", "info": "info"}


@dataclass
class Alert:
    severity: str  # crit | warn | ok | info
    title: str
    body: str = ""
    node: str = ""
    key: str = ""
    ts: float = field(default_factory=time.time)


def sentence(text: str) -> str:
    """Turn a check's short summary into a sentence for a chat message."""
    text = text.strip()
    if not text:
        return text
    if text[0].islower():
        text = text[0].upper() + text[1:]
    return text if text[-1] in ".!?" else text + "."


def render_text(alert: Alert, host_label: str) -> str:
    """The message as people read it in a chat."""
    where = host_label if not alert.node else "%s / %s" % (host_label, alert.node)
    lines = ["%s %s — %s" % (ICONS.get(alert.severity, "🔵"), where, alert.title)]
    if alert.body:
        lines.append(alert.body)
    return "\n".join(lines)


class ChannelError(Exception):
    def __init__(self, message: str, retry_after: Optional[float] = None, permanent: bool = False) -> None:
        super().__init__(message)
        self.retry_after = retry_after
        self.permanent = permanent


class Redactor:
    """Replaces known secret values in any text with a placeholder."""

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        # Longest first, so a secret that contains another one is fully replaced.
        self._secrets = sorted({s for s in secrets if s and len(s) >= 6}, key=len, reverse=True)

    def redact(self, text: str) -> str:
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, "[redacted]")
        return text


class RedactingFilter(logging.Filter):
    """Logging filter that scrubs secrets from messages and tracebacks."""

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._redactor = redactor
        self._formatter = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = self._redactor.redact(record.getMessage())
            record.args = ()
            if record.exc_info:
                record.exc_text = self._redactor.redact(self._formatter.formatException(record.exc_info))
                record.exc_info = None
            elif record.exc_text:
                record.exc_text = self._redactor.redact(record.exc_text)
        except Exception:  # a logging filter must never raise
            record.msg, record.args = "(log message withheld: it could not be checked for secrets)", ()
            record.exc_info, record.exc_text = None, None
        return True


def http_request(
    method: str,
    url: str,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    max_reply: int = 64 * 1024,
) -> Tuple[int, bytes]:
    """One HTTP request with no redirects, no proxy and a capped reply.

    Raises ChannelError with text that never includes the URL, because alert
    URLs usually carry a token.
    """
    try:
        endpoint = parse_endpoint(url)
    except ValueError as exc:
        raise ChannelError("the address is not valid (%s)" % exc, permanent=True)
    if endpoint.scheme != "https" and not endpoint.is_loopback:
        raise ChannelError("refusing to send over plain http", permanent=True)
    send_headers = {"User-Agent": "beldex-watchdog/%s" % __version__, "Connection": "close"}
    if headers:
        send_headers.update(headers)
    conn: Any
    if endpoint.scheme == "https":
        conn = http.client.HTTPSConnection(endpoint.host, endpoint.port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(endpoint.host, endpoint.port, timeout=timeout)
    try:
        conn.request(method, endpoint.path, body=body, headers=send_headers)
        response = conn.getresponse()
        data = response.read(max_reply + 1)[:max_reply]
        return response.status, data
    except ssl.SSLCertVerificationError:
        raise ChannelError("the server's TLS certificate could not be verified", permanent=True)
    except (socket.timeout, TimeoutError):
        raise ChannelError("no reply within %gs" % timeout)
    except (http.client.HTTPException, OSError) as exc:
        raise ChannelError("network error (%s)" % type(exc).__name__)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _json_or_empty(data: bytes) -> Dict[str, Any]:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _retry_after(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 3600:
        return float(value)
    return None


class Channel:
    name = "channel"

    def send(self, alert: Alert, text: str) -> None:
        raise NotImplementedError


class TelegramChannel(Channel):
    name = "telegram"

    def __init__(self, bot_token: Secret, chat_id: str, api_base: str = "https://api.telegram.org", timeout: float = 10.0) -> None:
        self._token = bot_token
        self._chat_id = chat_id
        self._api_base = api_base.rstrip("/")
        self._timeout = timeout

    def send(self, alert: Alert, text: str) -> None:
        payload = {"chat_id": self._chat_id, "text": text[:4000], "disable_web_page_preview": True}
        status, data = http_request(
            "POST",
            "%s/bot%s/sendMessage" % (self._api_base, self._token.reveal()),
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            timeout=self._timeout,
        )
        reply = _json_or_empty(data)
        if status == 200 and reply.get("ok") is True:
            return
        description = clean_text(reply.get("description", ""), 120)
        parameters = reply.get("parameters")
        retry = _retry_after(parameters.get("retry_after")) if isinstance(parameters, dict) else None
        if status == 401:
            raise ChannelError("Telegram rejected the bot token. Check bot_token.", permanent=True)
        if status in (400, 403):
            raise ChannelError(
                "Telegram refused the message (%s). Check chat_id, and that the bot was started or added to the chat."
                % (description or "HTTP %d" % status),
                permanent=True,
            )
        raise ChannelError("Telegram answered HTTP %d%s" % (status, (": " + description) if description else ""), retry_after=retry)


class DiscordChannel(Channel):
    name = "discord"

    def __init__(self, webhook_url: Secret, timeout: float = 10.0) -> None:
        self._url = webhook_url
        self._timeout = timeout

    def send(self, alert: Alert, text: str) -> None:
        payload = {
            "content": text[:1900],
            "username": "Beldex Watchdog",
            "allowed_mentions": {"parse": []},  # text can never ping @everyone or a role
        }
        status, data = http_request(
            "POST",
            self._url.reveal(),
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            timeout=self._timeout,
        )
        if status in (200, 204):
            return
        reply = _json_or_empty(data)
        if status in (401, 403, 404):
            raise ChannelError("Discord rejected the webhook (HTTP %d). It may have been deleted; check webhook_url." % status, permanent=True)
        raise ChannelError("Discord answered HTTP %d" % status, retry_after=_retry_after(reply.get("retry_after")))


class WebhookChannel(Channel):
    """POSTs the alert as JSON. With a secret set, the body is signed with HMAC-SHA256."""

    name = "webhook"

    def __init__(self, url: Secret, secret: Optional[Secret], host_label: str, timeout: float = 10.0) -> None:
        self._url = url
        self._secret = secret
        self._host_label = host_label
        self._timeout = timeout

    def send(self, alert: Alert, text: str) -> None:
        body = json.dumps(
            {
                "version": 1,
                "source": "beldex-watchdog",
                "host": self._host_label,
                "node": alert.node,
                "severity": SEVERITY_WORDS.get(alert.severity, alert.severity),
                "key": alert.key,
                "title": alert.title,
                "body": alert.body,
                "text": text,
                "timestamp": int(alert.ts),
            },
            sort_keys=True,
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._secret:
            stamp = str(int(time.time()))
            digest = hmac.new(self._secret.reveal().encode("utf-8"), stamp.encode("ascii") + b"." + body, hashlib.sha256)
            headers["X-Watchdog-Timestamp"] = stamp
            headers["X-Watchdog-Signature"] = "sha256=" + digest.hexdigest()
        status, _ = http_request("POST", self._url.reveal(), body=body, headers=headers, timeout=self._timeout)
        if 200 <= status < 300:
            return
        raise ChannelError("the webhook answered HTTP %d" % status, permanent=status in (400, 401, 403, 404, 410))


def build_channels(config: Config) -> List[Channel]:
    channels: List[Channel] = []
    if config.telegram:
        channels.append(TelegramChannel(config.telegram.bot_token, config.telegram.chat_id))
    if config.discord:
        channels.append(DiscordChannel(config.discord.webhook_url))
    if config.webhook:
        channels.append(WebhookChannel(config.webhook.url, config.webhook.secret, config.watchdog.host_label))
    return channels


class Dispatcher:
    """Queues alerts and delivers them to every channel, with retries and a rate limit."""

    def __init__(
        self,
        channels: Sequence[Channel],
        host_label: str,
        max_per_hour: int = 30,
        retry_delays: Sequence[float] = (5.0, 30.0),
        redactor: Optional[Redactor] = None,
    ) -> None:
        self.channels = list(channels)
        self.host_label = host_label
        self.max_per_hour = max_per_hour
        self.retry_delays = tuple(retry_delays)
        self.redactor = redactor or Redactor()
        self._queue: "queue.Queue[Optional[Alert]]" = queue.Queue(maxsize=500)
        self._recent: Deque[float] = deque()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._held_back = 0
        self.sent = 0
        self.failed = 0
        self.suppressed = 0
        self.last_error = ""
        self.last_sent_at: Optional[float] = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="alerts", daemon=True)
            self._thread.start()

    def close(self, timeout: float = 15.0) -> None:
        """Deliver what is queued (within `timeout`), then stop."""
        if self._thread is None:
            return
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout)
        self._stop.set()

    def submit(self, alert: Alert) -> bool:
        """Queue an alert. Returns False if it was held back by the rate limit."""
        text = render_text(alert, self.host_label)
        level = logging.WARNING if alert.severity in ("crit", "warn") else logging.INFO
        log.log(level, "ALERT [%s] %s", SEVERITY_WORDS.get(alert.severity, alert.severity), text.replace("\n", " | "))
        now = time.monotonic()
        with self._lock:
            while self._recent and now - self._recent[0] > 3600.0:
                self._recent.popleft()
            if len(self._recent) >= self.max_per_hour:
                self.suppressed += 1
                self._held_back += 1
                return False
            self._recent.append(now)
        if not self.channels:
            return True
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            with self._lock:
                self.suppressed += 1
                self._held_back += 1
            return False
        return True

    def send_now(self, alert: Alert) -> Dict[str, Optional[str]]:
        """Send to every channel right away (no retry). Maps channel name to an error or None."""
        text = render_text(alert, self.host_label)
        results: Dict[str, Optional[str]] = {}
        for channel in self.channels:
            try:
                channel.send(alert, text)
                results[channel.name] = None
            except ChannelError as exc:
                results[channel.name] = self.redactor.redact(str(exc))
            except Exception as exc:  # defensive: report, never leak details
                results[channel.name] = "unexpected error (%s)" % type(exc).__name__
        return results

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "channels": [channel.name for channel in self.channels],
                "sent": self.sent,
                "failed": self.failed,
                "suppressed": self.suppressed,
                "last_error": self.last_error,
                "last_sent_at": self.last_sent_at,
                "queued": self._queue.qsize(),
            }

    def _run(self) -> None:
        while True:
            try:
                alert = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._stop.is_set():
                    return
                continue
            if alert is None:
                return
            try:
                self._deliver(alert)
            except Exception:
                log.exception("Unexpected error while delivering an alert")

    def _deliver(self, alert: Alert) -> None:
        text = render_text(alert, self.host_label)
        with self._lock:
            held, self._held_back = self._held_back, 0
        if held:
            text += "\n(%d earlier alert%s held back by the rate limit of %d per hour.)" % (
                held, " was" if held == 1 else "s were", self.max_per_hour,
            )
        pending = list(self.channels)
        delays = list(self.retry_delays)
        while pending:
            failed: List[Channel] = []
            wait_hint = 0.0
            for channel in pending:
                try:
                    channel.send(alert, text)
                    with self._lock:
                        self.sent += 1
                        self.last_sent_at = time.time()
                except ChannelError as exc:
                    message = self.redactor.redact(str(exc))
                    with self._lock:
                        self.last_error = "%s: %s" % (channel.name, message)
                    if exc.permanent or not delays:
                        with self._lock:
                            self.failed += 1
                        log.error("Alert not delivered to %s: %s", channel.name, message)
                    else:
                        log.warning("Alert to %s failed, will retry: %s", channel.name, message)
                        failed.append(channel)
                        wait_hint = max(wait_hint, min(exc.retry_after or 0.0, 60.0))
                except Exception as exc:
                    with self._lock:
                        self.failed += 1
                        self.last_error = "%s: unexpected error (%s)" % (channel.name, type(exc).__name__)
                    log.error("Alert not delivered to %s: unexpected error (%s)", channel.name, type(exc).__name__)
            pending = failed
            if pending:
                if self._stop.wait(max(delays.pop(0), wait_hint)):
                    with self._lock:
                        self.failed += len(pending)
                    return


class NullDispatcher(Dispatcher):
    """Accepts alerts and drops them: used by `check`, which only reports."""

    def __init__(self) -> None:
        super().__init__([], "", max_per_hour=1)

    def submit(self, alert: Alert) -> bool:
        return True


class CheckAlertTracker:
    """Turns a stream of check results into alerts, without repeating itself.

    A problem is announced once when it appears, again if it gets worse, as a
    reminder while it stays critical, and once more when it is resolved. Nothing
    is sent while the node is paused; anything still wrong when the pause ends
    is announced then.
    """

    def __init__(self, node: str, config: AlertsConfig, saved: Optional[Dict[str, Any]] = None) -> None:
        self.node = node
        self.config = config
        self.state: Dict[str, Dict[str, Any]] = {}
        if isinstance(saved, dict):
            for key, value in saved.items():
                if isinstance(value, dict):
                    self.state[str(key)] = {
                        "status": value.get("status") if value.get("status") in ("ok", "warn", "crit") else "ok",
                        "since": float(value.get("since") or 0.0),
                        "announced": value.get("announced") if value.get("announced") in ("warn", "crit") else "",
                        "raised_at": float(value["raised_at"]) if isinstance(value.get("raised_at"), (int, float)) else None,
                        "last_sent": float(value.get("last_sent") or 0.0),
                        "ok_streak": int(value.get("ok_streak") or 0),
                    }

    def export(self) -> Dict[str, Any]:
        return {key: dict(value) for key, value in self.state.items()}

    def process(self, checks: Sequence[Any], paused: bool, now: float) -> List[Alert]:
        alerts: List[Alert] = []
        minimum = SEVERITY_RANK[self.config.min_severity]
        for check in checks:
            if check.status == "unknown":
                continue  # no information: neither raises nor resolves anything
            entry = self.state.setdefault(
                check.key, {"status": "ok", "since": now, "announced": "", "raised_at": None, "last_sent": 0.0, "ok_streak": 0}
            )
            if check.status != entry["status"]:
                entry["status"] = check.status
                entry["since"] = now
            entry["ok_streak"] = entry["ok_streak"] + 1 if check.status == "ok" else 0
            if paused:
                continue
            announced = entry["announced"]
            body = sentence(check.summary) if not check.advice else "%s\n→ %s" % (sentence(check.summary), check.advice)
            if check.status in ("warn", "crit"):
                rank = SEVERITY_RANK[check.status]
                eligible = check.alert and rank >= minimum
                if eligible and rank > SEVERITY_RANK.get(announced or "ok", 0):
                    if not announced:
                        entry["raised_at"] = check.since if check.since is not None else now
                    title = check.title if not announced else "%s (now critical)" % check.title
                    alerts.append(Alert(check.status, title, body, self.node, check.key, now))
                    entry["announced"] = check.status
                    entry["last_sent"] = now
                elif announced == "crit" and check.status == "warn" and eligible:
                    alerts.append(Alert("warn", "%s (improved, still a warning)" % check.title, body, self.node, check.key, now))
                    entry["announced"] = "warn"
                    entry["last_sent"] = now
                elif (
                    announced == "crit"
                    and self.config.reminder_interval > 0
                    and now - entry["last_sent"] >= self.config.reminder_interval
                ):
                    lasted = fmt_duration(now - entry["raised_at"]) if entry["raised_at"] is not None else "a while"
                    alerts.append(Alert("crit", "%s (still a problem after %s)" % (check.title, lasted), body, self.node, check.key, now))
                    entry["last_sent"] = now
            elif announced and entry["ok_streak"] >= self.config.recover_after:
                lasted = ""
                if entry["raised_at"] is not None:
                    lasted = " The problem lasted %s." % fmt_duration(now - entry["raised_at"])
                alerts.append(Alert("ok", "%s: back to normal" % check.title, sentence(check.summary) + lasted, self.node, check.key, now))
                entry["announced"] = ""
                entry["raised_at"] = None
                entry["last_sent"] = now
        return alerts
