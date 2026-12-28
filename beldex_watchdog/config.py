"""Configuration loading and validation.

The config is an INI file (standard library `configparser`, so no third-party
parser is needed on the node). Validation is strict on purpose: an unknown key
is an error rather than something silently ignored, because a typo such as
`auto_restrat = yes` would otherwise leave an operator believing a protection
is on when it is not.
"""

from __future__ import annotations

import configparser
import difflib
import ipaddress
import os
import re
import shlex
import socket
import stat
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple, TypeVar
from urllib.parse import urlsplit

from .util import clean_text, parse_bool, parse_duration, parse_size, resolve_executable

T = TypeVar("T")

DEFAULT_CONFIG_PATH = "/etc/beldex-watchdog/config.ini"
DEFAULT_STATE_DIR = "/var/lib/beldex-watchdog"

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\\@-]{0,239}\.service$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_TELEGRAM_TOKEN_RE = re.compile(r"^\d{5,20}:[A-Za-z0-9_-]{30,64}$")
_TELEGRAM_CHAT_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,63})$")
_DISCORD_HOSTS = ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com")

SEVERITY_RANK = {"ok": 0, "unknown": 0, "warn": 1, "crit": 2}


class ConfigError(Exception):
    """Raised with every problem found, so the operator can fix them in one pass."""

    def __init__(self, problems: List[str], path: str = "") -> None:
        self.problems = list(problems)
        self.path = path
        super().__init__(self.__str__())

    def __str__(self) -> str:
        head = "Configuration problem" + ("s" if len(self.problems) != 1 else "")
        if self.path:
            head += " in %s" % self.path
        return head + ":\n" + "\n".join("  - " + p for p in self.problems)


class Secret:
    """Holds a credential so that it cannot leak through repr(), str() or logging."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def display(self) -> str:
        host = "[%s]" % self.host if ":" in self.host else self.host
        return "%s://%s:%d" % (self.scheme, host, self.port)

    @property
    def is_loopback(self) -> bool:
        return is_loopback_host(self.host)


def is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_endpoint(url: str, default_path: str = "/") -> Endpoint:
    """Validate an http(s) URL and split it. Rejects embedded credentials."""
    text = url.strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ValueError("not a valid URL (%s)" % exc)
    if parts.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("URL must not contain a user name or password")
    host = parts.hostname or ""
    if not host:
        raise ValueError("URL has no host")
    if ":" not in host and not _HOST_RE.match(host):
        raise ValueError("URL host contains unexpected characters")
    if parts.fragment:
        raise ValueError("URL must not contain a #fragment")
    path = parts.path or default_path
    if parts.query:
        path += "?" + parts.query
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in path):
        raise ValueError("URL path contains spaces or non-ASCII characters")
    return Endpoint(parts.scheme, host, port or (443 if parts.scheme == "https" else 80), path)


# --------------------------------------------------------------------------- #
# Typed configuration objects
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class WatchdogConfig:
    host_label: str
    interval: float
    state_dir: str
    log_level: str


@dataclass(frozen=True)
class NodeConfig:
    name: str
    rpc: Endpoint
    unit: str
    pid_file: str
    process_name: str
    master_node: Optional[bool]  # None means "ask the daemon"
    auto_restart: bool
    restart_when_down: bool
    restart_on_stall: bool
    restart_command: Tuple[str, ...]
    data_dir: str
    systemd_scope: str = "system"  # "user" for a service in the user's own systemd session

    @property
    def systemctl(self) -> Tuple[str, ...]:
        """The systemctl command for this node's scope."""
        return ("systemctl", "--user") if self.systemd_scope == "user" else ("systemctl",)

    @property
    def log_hint(self) -> str:
        if not self.unit:
            return "the daemon log"
        return ("journalctl --user-unit %s -n 50" if self.systemd_scope == "user" else "journalctl -u %s -n 50") % self.unit

    @property
    def process_mode(self) -> str:
        if self.unit:
            return "systemd"
        if self.pid_file:
            return "pidfile"
        if self.process_name:
            return "name"
        return "none"

    @property
    def restart_hint(self) -> str:
        """The restart command as an operator would type it, or '' if none is known."""
        return shlex.join(self.restart_command) if self.restart_command else ""


@dataclass(frozen=True)
class Thresholds:
    rpc_timeout: float = 15.0
    wedge_after: float = 180.0
    wedge_min_failures: int = 4
    startup_grace: float = 600.0
    down_after: float = 120.0
    stall_warn_after: float = 300.0
    stall_crit_after: float = 900.0
    lag_warn_blocks: int = 10
    proof_warn_after: Optional[float] = None  # None: derive from the network type
    proof_crit_after: Optional[float] = None
    service_ping_warn_after: float = 300.0
    service_ping_crit_after: float = 1800.0
    disk_warn_below: int = 10 * 1024**3
    disk_crit_below: int = 3 * 1024**3
    max_restarts: int = 3
    restart_window: float = 6 * 3600.0
    restart_timeout: float = 240.0


@dataclass(frozen=True)
class AlertsConfig:
    min_severity: str = "warn"
    reminder_interval: float = 6 * 3600.0
    max_per_hour: int = 30
    notify_on_start: bool = True
    recover_after: int = 2


@dataclass(frozen=True)
class TelegramConfig:
    bot_token: Secret
    chat_id: str


@dataclass(frozen=True)
class DiscordConfig:
    webhook_url: Secret


@dataclass(frozen=True)
class WebhookConfig:
    url: Secret
    secret: Optional[Secret]


@dataclass(frozen=True)
class HeartbeatConfig:
    url: Secret
    interval: float


@dataclass(frozen=True)
class ReferenceConfig:
    endpoints: Tuple[Endpoint, ...]
    interval: float


@dataclass(frozen=True)
class StatusPageConfig:
    enabled: bool
    bind: str
    port: int


@dataclass(frozen=True)
class DiagnosticsConfig:
    enabled: bool
    keep: int
    capture_gdb: bool
    journal_lines: int


@dataclass(frozen=True)
class Config:
    path: str
    watchdog: WatchdogConfig
    nodes: Tuple[NodeConfig, ...]
    thresholds: Thresholds
    alerts: AlertsConfig
    telegram: Optional[TelegramConfig]
    discord: Optional[DiscordConfig]
    webhook: Optional[WebhookConfig]
    heartbeat: Optional[HeartbeatConfig]
    reference: ReferenceConfig
    status_page: StatusPageConfig
    diagnostics: DiagnosticsConfig
    warnings: Tuple[str, ...] = ()

    def secret_values(self) -> List[str]:
        """Every credential in the config, for the log redaction filter."""
        found: List[str] = []
        if self.telegram:
            found.append(self.telegram.bot_token.reveal())
        if self.discord:
            found.append(self.discord.webhook_url.reveal())
        if self.webhook:
            found.append(self.webhook.url.reveal())
            if self.webhook.secret:
                found.append(self.webhook.secret.reveal())
        if self.heartbeat:
            found.append(self.heartbeat.url.reveal())
        return [value for value in found if value]

    def channel_names(self) -> List[str]:
        names = []
        if self.telegram:
            names.append("telegram")
        if self.discord:
            names.append("discord")
        if self.webhook:
            names.append("webhook")
        return names


# --------------------------------------------------------------------------- #
# Schema: every accepted key, per section. Anything else is rejected.
# --------------------------------------------------------------------------- #

_SCHEMA: Dict[str, Tuple[str, ...]] = {
    "watchdog": ("host_label", "interval", "state_dir", "log_level"),
    "node": (
        "rpc_url", "unit", "systemd_scope", "pid_file", "process_name", "master_node", "auto_restart",
        "restart_when_down", "restart_on_stall", "restart_command", "data_dir",
    ),
    "thresholds": (
        "rpc_timeout", "wedge_after", "wedge_min_failures", "startup_grace", "down_after",
        "stall_warn_after", "stall_crit_after", "lag_warn_blocks", "proof_warn_after",
        "proof_crit_after", "service_ping_warn_after", "service_ping_crit_after",
        "disk_warn_below", "disk_crit_below", "max_restarts", "restart_window", "restart_timeout",
    ),
    "alerts": ("min_severity", "reminder_interval", "max_per_hour", "notify_on_start", "recover_after"),
    "telegram": ("bot_token", "bot_token_file", "chat_id"),
    "discord": ("webhook_url", "webhook_url_file"),
    "webhook": ("url", "url_file", "secret", "secret_file"),
    "heartbeat": ("url", "url_file", "interval"),
    "reference": ("rpc_urls", "interval"),
    "status_page": ("enabled", "bind", "port"),
    "diagnostics": ("enabled", "keep", "capture_gdb", "journal_lines"),
}


class _Reader:
    """Reads one INI section, converting values and collecting problems."""

    def __init__(self, parser: configparser.ConfigParser, section: str, schema: str, problems: List[str]) -> None:
        self.section = section
        self.problems = problems
        self.values: Dict[str, str] = dict(parser.items(section)) if parser.has_section(section) else {}
        allowed = _SCHEMA[schema]
        for key in self.values:
            if key not in allowed:
                near = difflib.get_close_matches(key, allowed, n=1)
                hint = " Did you mean '%s'?" % near[0] if near else ""
                problems.append("[%s] unknown setting '%s'.%s" % (section, clean_text(key, 60), hint))

    def has(self, key: str) -> bool:
        return bool(self.values.get(key, "").strip())

    def raw(self, key: str) -> str:
        return self.values.get(key, "").strip()

    def get(self, key: str, convert: Callable[[str], T], default: T) -> T:
        raw = self.raw(key)
        if not raw:
            return default
        try:
            return convert(raw)
        except ValueError as exc:
            self.problems.append("[%s] %s: %s" % (self.section, key, exc))
            return default

    def fail(self, key: str, message: str) -> None:
        self.problems.append("[%s] %s: %s" % (self.section, key, message))


def _ranged_duration(low: float, high: float) -> Callable[[str], float]:
    def convert(raw: str) -> float:
        value = parse_duration(raw)
        if not low <= value <= high:
            raise ValueError("must be between %gs and %gs" % (low, high))
        return value

    return convert


def _ranged_int(low: int, high: int) -> Callable[[str], int]:
    def convert(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError:
            raise ValueError("expected a whole number, got %r" % raw)
        if not low <= value <= high:
            raise ValueError("must be between %d and %d" % (low, high))
        return value

    return convert


def _choice(*options: str) -> Callable[[str], str]:
    def convert(raw: str) -> str:
        value = raw.lower()
        if value not in options:
            raise ValueError("must be one of: %s" % ", ".join(options))
        return value

    return convert


def _optional_auto_duration(raw: str) -> Optional[float]:
    if raw.lower() == "auto":
        return None
    return _ranged_duration(1, 7 * 86400)(raw)


def _severity(raw: str) -> str:
    value = raw.lower()
    mapping = {"warning": "warn", "warn": "warn", "critical": "crit", "crit": "crit"}
    if value not in mapping:
        raise ValueError("must be 'warning' or 'critical'")
    return mapping[value]


def _resolve_path(base_dir: str, raw: str) -> str:
    expanded = raw
    credentials_dir = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if credentials_dir:
        expanded = expanded.replace("${CREDENTIALS_DIRECTORY}", credentials_dir)
    if not os.path.isabs(expanded):
        expanded = os.path.join(base_dir, expanded)
    return os.path.normpath(expanded)


def check_file_permissions(path: str, contains_secrets: bool) -> List[str]:
    """Return problems with a config or secret file's ownership and mode."""
    if os.name != "posix":
        return []
    try:
        info = os.stat(path)
    except OSError as exc:
        return ["%s: cannot be read (%s)" % (path, exc.strerror or exc)]
    problems = []
    mode = info.st_mode & 0o777
    if not stat.S_ISREG(info.st_mode):
        problems.append("%s: is not a regular file" % path)
    if info.st_uid not in (os.geteuid(), 0):
        problems.append("%s: is owned by uid %d; it must belong to this user or to root" % (path, info.st_uid))
    if mode & 0o022:
        problems.append(
            "%s: is writable by other users (mode %03o). Whoever can edit this file controls the "
            "restart command. Run: chmod 600 %s" % (path, mode, path)
        )
    elif contains_secrets and mode & 0o004:
        problems.append(
            "%s: holds secrets but every user on this machine can read it (mode %03o). "
            "Run: chmod 600 %s" % (path, mode, path)
        )
    return problems


class _SecretLoader:
    def __init__(self, base_dir: str, problems: List[str]) -> None:
        self.base_dir = base_dir
        self.problems = problems
        self.inline_used = False

    def load(self, reader: _Reader, key: str) -> Optional[Secret]:
        inline = reader.raw(key)
        file_key = key + "_file"
        file_ref = reader.raw(file_key)
        if inline and file_ref:
            reader.fail(key, "set either %s or %s, not both" % (key, file_key))
            return None
        if inline:
            self.inline_used = True
            return Secret(inline)
        if not file_ref:
            return None
        path = _resolve_path(self.base_dir, file_ref)
        file_problems = check_file_permissions(path, contains_secrets=True)
        if file_problems:
            self.problems.extend(file_problems)
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                content = handle.read(8192)
        except (OSError, UnicodeDecodeError) as exc:
            reader.fail(file_key, "cannot read %s (%s)" % (path, exc))
            return None
        for line in content.splitlines():
            if line.strip():
                return Secret(line.strip())
        reader.fail(file_key, "%s is empty" % path)
        return None


def _parse_node(name: str, reader: _Reader, base_dir: str) -> Optional[NodeConfig]:
    ok = True
    if not _NODE_NAME_RE.match(name):
        reader.fail("name", "node names may use letters, digits, '.', '_' and '-' (max 32 characters)")
        ok = False

    rpc = None
    try:
        rpc = parse_endpoint(reader.raw("rpc_url") or "http://127.0.0.1:19091", default_path="/json_rpc")
        if rpc.path == "/":
            rpc = Endpoint(rpc.scheme, rpc.host, rpc.port, "/json_rpc")
    except ValueError as exc:
        reader.fail("rpc_url", str(exc))
        ok = False

    unit = reader.raw("unit")
    if unit and not _UNIT_RE.match(unit):
        reader.fail("unit", "expected a systemd service name such as beldex-node.service")
        ok = False

    scope = reader.get("systemd_scope", _choice("system", "user"), "system")
    if scope == "user" and not unit:
        reader.fail("systemd_scope", "is only meaningful together with 'unit'")
        ok = False

    pid_file = reader.raw("pid_file")
    if pid_file:
        pid_file = _resolve_path(base_dir, pid_file)
    if unit and pid_file:
        reader.fail("pid_file", "set either unit or pid_file, not both")
        ok = False

    process_name = reader.raw("process_name")
    if reader.has("process_name"):
        if process_name.lower() == "none":
            process_name = ""
        elif not re.match(r"^[A-Za-z0-9_.-]{1,15}$", process_name):
            reader.fail("process_name", "expected a process name of at most 15 characters, or 'none'")
            ok = False
    elif not unit and not pid_file:
        process_name = "beldexd"

    def tri_state(raw: str) -> Optional[bool]:
        return None if raw.lower() == "auto" else parse_bool(raw)

    master_node = reader.get("master_node", tri_state, None)
    auto_restart = reader.get("auto_restart", parse_bool, False)
    restart_when_down = reader.get("restart_when_down", parse_bool, False)
    restart_on_stall = reader.get("restart_on_stall", parse_bool, False)

    restart_command: Tuple[str, ...] = ()
    if reader.has("restart_command"):
        try:
            restart_command = tuple(shlex.split(reader.raw("restart_command")))
        except ValueError as exc:
            reader.fail("restart_command", "cannot be parsed (%s)" % exc)
            ok = False
        if ok and not restart_command:
            reader.fail("restart_command", "is empty")
            ok = False
    elif unit:
        # "--" ends option parsing, so a unit name can never be read as a flag.
        # --no-ask-password: never wait for someone to type a password.
        restart_command = (("systemctl", "--user") if scope == "user" else ("systemctl",)) + ("--no-ask-password", "restart", "--", unit)

    wants_restart = auto_restart or restart_when_down or restart_on_stall
    if wants_restart and not restart_command:
        reader.fail("auto_restart", "needs either 'unit' or 'restart_command' so the watchdog knows how to restart the node")
        ok = False
    if wants_restart and restart_command and resolve_executable(restart_command[0]) is None:
        reader.fail("restart_command", "'%s' was not found or is not executable" % clean_text(restart_command[0], 80))
        ok = False

    data_dir = reader.raw("data_dir")
    if data_dir:
        data_dir = _resolve_path(base_dir, data_dir)

    if not ok or rpc is None:
        return None
    return NodeConfig(
        name=name,
        rpc=rpc,
        unit=unit,
        pid_file=pid_file,
        process_name=process_name,
        master_node=master_node,
        auto_restart=auto_restart,
        restart_when_down=restart_when_down,
        restart_on_stall=restart_on_stall,
        restart_command=restart_command,
        data_dir=data_dir,
        systemd_scope=scope,
    )


def _parse_thresholds(reader: _Reader) -> Thresholds:
    defaults = Thresholds()
    values = Thresholds(
        rpc_timeout=reader.get("rpc_timeout", _ranged_duration(0.2, 120), defaults.rpc_timeout),
        wedge_after=reader.get("wedge_after", _ranged_duration(1, 86400), defaults.wedge_after),
        wedge_min_failures=reader.get("wedge_min_failures", _ranged_int(2, 1000), defaults.wedge_min_failures),
        startup_grace=reader.get("startup_grace", _ranged_duration(0, 86400), defaults.startup_grace),
        down_after=reader.get("down_after", _ranged_duration(0, 86400), defaults.down_after),
        stall_warn_after=reader.get("stall_warn_after", _ranged_duration(1, 7 * 86400), defaults.stall_warn_after),
        stall_crit_after=reader.get("stall_crit_after", _ranged_duration(1, 7 * 86400), defaults.stall_crit_after),
        lag_warn_blocks=reader.get("lag_warn_blocks", _ranged_int(1, 10_000_000), defaults.lag_warn_blocks),
        proof_warn_after=reader.get("proof_warn_after", _optional_auto_duration, None),
        proof_crit_after=reader.get("proof_crit_after", _optional_auto_duration, None),
        service_ping_warn_after=reader.get("service_ping_warn_after", _ranged_duration(1, 86400), defaults.service_ping_warn_after),
        service_ping_crit_after=reader.get("service_ping_crit_after", _ranged_duration(1, 86400), defaults.service_ping_crit_after),
        disk_warn_below=reader.get("disk_warn_below", parse_size, defaults.disk_warn_below),
        disk_crit_below=reader.get("disk_crit_below", parse_size, defaults.disk_crit_below),
        max_restarts=reader.get("max_restarts", _ranged_int(1, 100), defaults.max_restarts),
        restart_window=reader.get("restart_window", _ranged_duration(1, 30 * 86400), defaults.restart_window),
        restart_timeout=reader.get("restart_timeout", _ranged_duration(1, 3600), defaults.restart_timeout),
    )
    if values.stall_warn_after > values.stall_crit_after:
        reader.fail("stall_warn_after", "must not be longer than stall_crit_after")
    if values.service_ping_warn_after > values.service_ping_crit_after:
        reader.fail("service_ping_warn_after", "must not be longer than service_ping_crit_after")
    if values.disk_crit_below > values.disk_warn_below:
        reader.fail("disk_crit_below", "must not be larger than disk_warn_below")
    if values.proof_warn_after and values.proof_crit_after and values.proof_warn_after > values.proof_crit_after:
        reader.fail("proof_warn_after", "must not be longer than proof_crit_after")
    return values


def load_config(path: str, check_permissions: bool = True) -> Config:
    """Read, validate and return the configuration, or raise ConfigError."""
    problems: List[str] = []
    warnings: List[str] = []
    path = os.path.abspath(path)
    base_dir = os.path.dirname(path)

    parser = configparser.ConfigParser(
        interpolation=None,  # '%' in a token or URL must stay literal
        strict=True,
        comment_prefixes=("#", ";"),
        inline_comment_prefixes=None,
        empty_lines_in_values=False,
        default_section="__no_defaults__",
    )
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parser.read_file(handle, source=path)
    except FileNotFoundError:
        raise ConfigError(["the file does not exist. Create one with: beldex-watchdog --config %s init" % shlex.quote(path)], path)
    except PermissionError:
        raise ConfigError(["the file cannot be read by this user"], path)
    except (configparser.Error, UnicodeDecodeError) as exc:
        raise ConfigError([clean_text(str(exc), 300)], path)

    node_sections = [name for name in parser.sections() if name.startswith("node:")]
    for section in parser.sections():
        if section not in _SCHEMA and not section.startswith("node:"):
            near = difflib.get_close_matches(section, list(_SCHEMA) + ["node:main"], n=1)
            hint = " Did you mean [%s]?" % near[0] if near else ""
            problems.append("unknown section [%s].%s" % (clean_text(section, 60), hint))
    if parser.has_section("node"):
        problems.append("[node] needs a name, for example [node:main]")

    # [watchdog]
    reader = _Reader(parser, "watchdog", "watchdog", problems)
    host_label = clean_text(reader.raw("host_label") or socket.gethostname() or "node", 64)
    state_dir = _resolve_path(base_dir, reader.raw("state_dir") or DEFAULT_STATE_DIR)
    watchdog = WatchdogConfig(
        host_label=host_label,
        interval=reader.get("interval", _ranged_duration(1, 3600), 30.0),
        state_dir=state_dir,
        log_level=reader.get("log_level", _choice("debug", "info", "warning", "error"), "info"),
    )

    # [node:*]
    nodes: List[NodeConfig] = []
    if not node_sections:
        problems.append("no node is configured. Add a section such as [node:main] with rpc_url and unit")
    for section in node_sections:
        node = _parse_node(section[len("node:"):], _Reader(parser, section, "node", problems), base_dir)
        if node is not None:
            nodes.append(node)
    seen_urls: Dict[str, str] = {}
    for node in nodes:
        key = "%s%s" % (node.rpc.display, node.rpc.path)
        if key in seen_urls:
            problems.append("[node:%s] and [node:%s] use the same rpc_url" % (seen_urls[key], node.name))
        seen_urls[key] = node.name
        if node.rpc.scheme == "http" and not node.rpc.is_loopback:
            warnings.append(
                "[node:%s] rpc_url uses plain http to another machine; replies can be read or altered on the way" % node.name
            )

    thresholds = _parse_thresholds(_Reader(parser, "thresholds", "thresholds", problems))

    reader = _Reader(parser, "alerts", "alerts", problems)
    alerts = AlertsConfig(
        min_severity=reader.get("min_severity", _severity, "warn"),
        reminder_interval=reader.get("reminder_interval", _ranged_duration(0, 30 * 86400), 6 * 3600.0),
        max_per_hour=reader.get("max_per_hour", _ranged_int(1, 1000), 30),
        notify_on_start=reader.get("notify_on_start", parse_bool, True),
        recover_after=reader.get("recover_after", _ranged_int(1, 100), 2),
    )

    secrets = _SecretLoader(base_dir, problems)

    # [telegram]
    telegram = None
    reader = _Reader(parser, "telegram", "telegram", problems)
    token = secrets.load(reader, "bot_token")
    chat_id = reader.raw("chat_id")
    if token or chat_id:
        if not token:
            reader.fail("bot_token", "is required when chat_id is set")
        elif not _TELEGRAM_TOKEN_RE.match(token.reveal()):
            reader.fail("bot_token", "does not look like a Telegram bot token (expected digits, a colon, then letters)")
        elif not chat_id:
            reader.fail("chat_id", "is required when bot_token is set")
        elif not _TELEGRAM_CHAT_RE.match(chat_id):
            reader.fail("chat_id", "expected a numeric chat id (for example -1001234567890) or @channelname")
        else:
            telegram = TelegramConfig(token, chat_id)

    # [discord]
    discord = None
    reader = _Reader(parser, "discord", "discord", problems)
    hook = secrets.load(reader, "webhook_url")
    if hook:
        try:
            endpoint = parse_endpoint(hook.reveal())
            if endpoint.scheme != "https" or endpoint.host.lower() not in _DISCORD_HOSTS:
                raise ValueError("must be an https://discord.com/api/webhooks/... address")
            if not endpoint.path.startswith("/api/webhooks/"):
                raise ValueError("must be a Discord webhook address (/api/webhooks/...)")
            discord = DiscordConfig(hook)
        except ValueError as exc:
            reader.fail("webhook_url", str(exc))

    # [webhook]
    webhook = None
    reader = _Reader(parser, "webhook", "webhook", problems)
    hook = secrets.load(reader, "url")
    signing = secrets.load(reader, "secret")
    if hook:
        try:
            endpoint = parse_endpoint(hook.reveal())
            if endpoint.scheme != "https" and not endpoint.is_loopback:
                raise ValueError("must use https (plain http is only accepted for this machine itself)")
            webhook = WebhookConfig(hook, signing)
        except ValueError as exc:
            reader.fail("url", str(exc))
    elif signing:
        reader.fail("secret", "is set but url is empty")

    # [heartbeat]
    heartbeat = None
    reader = _Reader(parser, "heartbeat", "heartbeat", problems)
    beat = secrets.load(reader, "url")
    beat_interval = reader.get("interval", _ranged_duration(10, 86400), 300.0)
    if beat:
        try:
            endpoint = parse_endpoint(beat.reveal())
            if endpoint.scheme != "https" and not endpoint.is_loopback:
                raise ValueError("must use https (plain http is only accepted for this machine itself)")
            heartbeat = HeartbeatConfig(beat, beat_interval)
        except ValueError as exc:
            reader.fail("url", str(exc))

    # [reference]
    reader = _Reader(parser, "reference", "reference", problems)
    endpoints: List[Endpoint] = []
    for item in re.split(r"[\s,]+", reader.raw("rpc_urls")):
        if not item:
            continue
        try:
            endpoint = parse_endpoint(item, default_path="/json_rpc")
            if endpoint.path == "/":
                endpoint = Endpoint(endpoint.scheme, endpoint.host, endpoint.port, "/json_rpc")
            endpoints.append(endpoint)
        except ValueError as exc:
            reader.fail("rpc_urls", "%s: %s" % (clean_text(item, 80), exc))
    if len(endpoints) > 8:
        reader.fail("rpc_urls", "at most 8 reference nodes are supported")
    reference = ReferenceConfig(tuple(endpoints[:8]), reader.get("interval", _ranged_duration(5, 86400), 120.0))
    for node in nodes:
        if node.restart_on_stall and not endpoints:
            problems.append(
                "[node:%s] restart_on_stall needs [reference] rpc_urls: without a second node to compare with, the "
                "watchdog cannot tell a stuck node from a stalled network" % node.name
            )

    # [status_page]
    reader = _Reader(parser, "status_page", "status_page", problems)
    bind = reader.raw("bind") or "127.0.0.1"
    if not is_loopback_host(bind):
        reader.fail(
            "bind",
            "the status page only listens on this machine (127.0.0.1 or ::1). To view it from elsewhere use an "
            "SSH tunnel: ssh -L 8787:127.0.0.1:8787 your-node",
        )
    status_page = StatusPageConfig(
        enabled=reader.get("enabled", parse_bool, True),
        bind="127.0.0.1" if bind.lower() == "localhost" else bind,
        port=reader.get("port", _ranged_int(0, 65535), 8787),
    )

    # [diagnostics]
    reader = _Reader(parser, "diagnostics", "diagnostics", problems)
    diagnostics = DiagnosticsConfig(
        enabled=reader.get("enabled", parse_bool, True),
        keep=reader.get("keep", _ranged_int(1, 1000), 10),
        capture_gdb=reader.get("capture_gdb", parse_bool, False),
        journal_lines=reader.get("journal_lines", _ranged_int(0, 5000), 200),
    )

    if check_permissions:
        problems.extend(check_file_permissions(path, contains_secrets=secrets.inline_used))

    if not (telegram or discord or webhook):
        warnings.append("no alert channel is configured: problems will only appear in the log and on the status page")
    for node in nodes:
        if not (node.auto_restart or node.restart_when_down or node.restart_on_stall):
            warnings.append("[node:%s] auto_restart is off: the watchdog will alert but will not restart this node" % node.name)

    if problems:
        raise ConfigError(problems, path)
    return Config(
        path=path,
        watchdog=watchdog,
        nodes=tuple(nodes),
        thresholds=thresholds,
        alerts=alerts,
        telegram=telegram,
        discord=discord,
        webhook=webhook,
        heartbeat=heartbeat,
        reference=reference,
        status_page=status_page,
        diagnostics=diagnostics,
        warnings=tuple(warnings),
    )
