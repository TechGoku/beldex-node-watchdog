"""JSON-RPC probe for beldexd.

The interesting part is *how* a call fails, because that is what separates a
hung daemon from a stopped one:

* connection refused  -> nothing is listening (daemon stopped, or still starting)
* timeout             -> something accepted the connection (or the backlog is
                         full) but no answer came back: the wedge signature
* error               -> the daemon answered, but not with a usable reply

Replies are treated as untrusted input: size-capped, type-checked and cleaned
before any of their text can reach a log line, a terminal or an alert.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import __version__
from .config import Endpoint
from .util import clean_text

OUTCOME_OK = "ok"
OUTCOME_REFUSED = "refused"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_ERROR = "error"

MAX_REPLY_BYTES = 8 * 1024 * 1024
_MAX_SAFE_INT = 2**53

# Bits of last_decommission_reason_consensus_all, from the daemon's RPC docs.
DECOMMISSION_REASONS = (
    (0x01, "missed uptime proofs"),
    (0x02, "missed checkpoint votes"),
    (0x04, "missed POS blocks"),
    (0x08, "storage server unreachable"),
    (0x10, "quorumnet unreachable"),
    (0x20, "system clock too far off"),
    (0x40, "belnet unreachable"),
)

# Uptime-proof timing per network, from cryptonote_config.h:
# (how often a proof is sent, how long one stays valid).
PROOF_TIMING = {
    "mainnet": (3600.0, 7500.0),
    "testnet": (600.0, 1260.0),
    "devnet": (60.0, 125.0),
}

_tls_context: Optional[ssl.SSLContext] = None


def _get_tls_context() -> ssl.SSLContext:
    global _tls_context
    if _tls_context is None:
        _tls_context = ssl.create_default_context()  # verifies certificate and host name
    return _tls_context


@dataclass
class RpcResult:
    outcome: str
    latency: float
    phase: str = ""
    error: str = ""
    result: Optional[Dict[str, Any]] = None

    @property
    def ok(self) -> bool:
        return self.outcome == OUTCOME_OK

    @property
    def unresponsive(self) -> bool:
        """True when the daemon gave no answer at all (as opposed to a bad one)."""
        return self.outcome in (OUTCOME_REFUSED, OUTCOME_TIMEOUT)


def call(
    endpoint: Endpoint,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
    max_bytes: int = MAX_REPLY_BYTES,
) -> RpcResult:
    """Make one JSON-RPC call bounded by a total deadline. Never raises."""
    started = time.monotonic()
    deadline = started + timeout

    def done(outcome: str, phase: str, error: str = "", result: Optional[Dict[str, Any]] = None) -> RpcResult:
        return RpcResult(outcome, time.monotonic() - started, phase, clean_text(error, 200), result)

    request: Dict[str, Any] = {"jsonrpc": "2.0", "id": "0", "method": method}
    if params:
        request["params"] = params
    body = json.dumps(request).encode("utf-8")

    conn: Any
    if endpoint.scheme == "https":
        conn = http.client.HTTPSConnection(endpoint.host, endpoint.port, timeout=timeout, context=_get_tls_context())
    else:
        conn = http.client.HTTPConnection(endpoint.host, endpoint.port, timeout=timeout)
    try:
        try:
            conn.connect()
        except ConnectionRefusedError:
            return done(OUTCOME_REFUSED, "connect", "connection refused")
        except (socket.timeout, TimeoutError):
            return done(OUTCOME_TIMEOUT, "connect", "no answer to the connection attempt")
        except ssl.SSLError as exc:
            return done(OUTCOME_ERROR, "connect", "TLS error: %s" % (exc.reason or type(exc).__name__))
        except OSError as exc:
            return done(OUTCOME_ERROR, "connect", "cannot connect: %s" % (exc.strerror or type(exc).__name__))

        try:
            _apply_deadline(conn, deadline)
            conn.request(
                "POST",
                endpoint.path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "beldex-watchdog/%s" % __version__,
                    "Connection": "close",
                },
            )
            _apply_deadline(conn, deadline)
            response = conn.getresponse()
            chunks: List[bytes] = []
            received = 0
            while True:
                _apply_deadline(conn, deadline)
                chunk = response.read1(65536)
                if not chunk:
                    break
                received += len(chunk)
                if received > max_bytes:
                    return done(OUTCOME_ERROR, "response", "reply is larger than %d bytes" % max_bytes)
                chunks.append(chunk)
        except (socket.timeout, TimeoutError):
            return done(OUTCOME_TIMEOUT, "response", "connected, but no reply within %gs" % timeout)
        except (http.client.HTTPException, OSError) as exc:
            return done(OUTCOME_ERROR, "response", "connection broke: %s" % type(exc).__name__)

        if response.status != 200:
            return done(OUTCOME_ERROR, "response", "HTTP status %d" % response.status)
        try:
            payload = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError):
            return done(OUTCOME_ERROR, "parse", "reply is not valid JSON")
        if not isinstance(payload, dict):
            return done(OUTCOME_ERROR, "parse", "reply is not a JSON object")
        if payload.get("error") is not None:
            err = payload["error"]
            message = err.get("message", "") if isinstance(err, dict) else err
            return done(OUTCOME_ERROR, "rpc", "daemon returned an error: %s" % clean_text(message, 120))
        result = payload.get("result")
        if not isinstance(result, dict):
            return done(OUTCOME_ERROR, "parse", "reply has no result object")
        return done(OUTCOME_OK, "done", result=result)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _apply_deadline(conn: Any, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("deadline passed")
    if conn.sock is not None:
        conn.sock.settimeout(remaining)


# --------------------------------------------------------------------------- #
# Typed views of the replies. Every field is validated; anything odd is dropped.
# --------------------------------------------------------------------------- #


def _int(data: Dict[str, Any], key: str, low: int = 0, high: int = _MAX_SAFE_INT) -> Optional[int]:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def _bool(data: Dict[str, Any], key: str) -> Optional[bool]:
    value = data.get(key)
    return value if isinstance(value, bool) else None


def _text(data: Dict[str, Any], key: str, max_len: int = 80) -> str:
    value = data.get(key)
    return clean_text(value, max_len) if isinstance(value, str) else ""


def _version(data: Dict[str, Any], key: str) -> str:
    value = data.get(key)
    if isinstance(value, list) and 1 <= len(value) <= 4 and all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 100000 for v in value):
        return ".".join(str(v) for v in value)
    return ""


def _hex(data: Dict[str, Any], key: str, length: int = 64) -> str:
    value = data.get(key)
    if isinstance(value, str) and len(value) == length and all(c in "0123456789abcdefABCDEF" for c in value):
        return value.lower()
    return ""


def _ip(data: Dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or len(value) > 45:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


@dataclass
class NodeInfo:
    """The parts of get_info the watchdog uses."""

    height: int
    target_height: int = 0
    nettype: str = "mainnet"
    version: str = ""
    status_line: str = ""
    block_target: int = 30
    offline: bool = False
    # The fields below are only sent on an admin (unrestricted) RPC connection.
    admin: bool = False
    master_node: Optional[bool] = None
    start_time: Optional[int] = None
    last_storage_ping: Optional[int] = None
    last_belnet_ping: Optional[int] = None
    free_space: Optional[int] = None
    peers_out: Optional[int] = None
    peers_in: Optional[int] = None
    database_size: Optional[int] = None

    def to_public(self) -> Dict[str, Any]:
        return {
            "height": self.height,
            "target_height": self.target_height,
            "nettype": self.nettype,
            "version": self.version,
            "status_line": self.status_line,
            "admin": self.admin,
            "master_node": self.master_node,
            "start_time": self.start_time,
            "free_space": self.free_space,
            "peers_out": self.peers_out,
            "peers_in": self.peers_in,
            "database_size": self.database_size,
            "offline": self.offline,
        }


def parse_info(result: Dict[str, Any]) -> NodeInfo:
    """Turn a get_info reply into NodeInfo, or raise ValueError if it is unusable."""
    status = result.get("status")
    if status != "OK":
        raise ValueError("daemon status is %s" % clean_text(status, 60))
    height = _int(result, "height", low=1)
    if height is None:
        raise ValueError("reply has no valid height")
    nettype = _text(result, "nettype", 16)
    if nettype not in ("mainnet", "testnet", "devnet", "fakechain"):
        nettype = "mainnet"
    master_node = _bool(result, "master_node")
    start_time = _int(result, "start_time")
    return NodeInfo(
        height=height,
        target_height=_int(result, "target_height") or 0,
        nettype=nettype,
        version=_text(result, "version", 40),
        status_line=_text(result, "status_line", 160),
        block_target=_int(result, "target", low=1, high=3600) or 30,
        offline=bool(_bool(result, "offline")),
        admin=start_time is not None,
        master_node=master_node,
        start_time=start_time,
        last_storage_ping=_int(result, "last_storage_server_ping"),
        last_belnet_ping=_int(result, "last_belnet_ping"),
        free_space=_int(result, "free_space", high=2**63),
        peers_out=_int(result, "outgoing_connections_count", high=1_000_000),
        peers_in=_int(result, "incoming_connections_count", high=1_000_000),
        database_size=_int(result, "database_size", high=2**63),
    )


@dataclass
class MasterNodeState:
    """This daemon's own master node entry, from get_master_node_status."""

    is_master_node: bool = True
    registered: bool = False
    pubkey: str = ""
    public_ip: str = ""
    funded: bool = False
    active: bool = False
    last_uptime_proof: int = 0
    earned_downtime_blocks: Optional[int] = None
    decommission_count: int = 0
    reasons: List[str] = field(default_factory=list)
    state_height: Optional[int] = None
    registration_height: Optional[int] = None
    requested_unlock_height: int = 0
    total_contributed: Optional[int] = None
    staking_requirement: Optional[int] = None
    version: str = ""
    storage_version: str = ""
    belnet_version: str = ""

    @property
    def label(self) -> str:
        if not self.is_master_node:
            return "not a master node"
        if not self.registered:
            return "not registered"
        if not self.funded:
            return "awaiting contributions"
        return "active" if self.active else "decommissioned"

    def to_public(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "registered": self.registered,
            "funded": self.funded,
            "active": self.active,
            "pubkey": self.pubkey,
            "public_ip": self.public_ip,
            "last_uptime_proof": self.last_uptime_proof,
            "earned_downtime_blocks": self.earned_downtime_blocks,
            "decommission_count": self.decommission_count,
            "reasons": list(self.reasons),
            "state_height": self.state_height,
            "registration_height": self.registration_height,
            "requested_unlock_height": self.requested_unlock_height,
            "version": self.version,
            "storage_version": self.storage_version,
            "belnet_version": self.belnet_version,
        }


def _decommission_reasons(state: Dict[str, Any]) -> List[str]:
    reasons: List[str] = []
    bits = _int(state, "last_decommission_reason_consensus_all", high=0xFFFF)
    if bits:
        reasons = [label for bit, label in DECOMMISSION_REASONS if bits & bit]
    if not reasons:
        named = state.get("decomm_reasons")
        if isinstance(named, dict) and isinstance(named.get("all"), list):
            reasons = [clean_text(item, 24) for item in named["all"][:8] if isinstance(item, str)]
    return reasons


def parse_master_node_entry(state: Dict[str, Any]) -> MasterNodeState:
    """Parse one master node entry (from get_master_node_status or get_master_nodes)."""
    registered = "registration_height" in state or "funded" in state
    return MasterNodeState(
        is_master_node=True,
        registered=registered,
        pubkey=_hex(state, "master_node_pubkey"),
        public_ip=_ip(state, "public_ip"),
        funded=bool(_bool(state, "funded")),
        active=bool(_bool(state, "active")),
        last_uptime_proof=_int(state, "last_uptime_proof") or 0,
        earned_downtime_blocks=_int(state, "earned_downtime_blocks", low=-(2**31), high=2**31),
        decommission_count=_int(state, "decommission_count") or 0,
        reasons=_decommission_reasons(state),
        state_height=_int(state, "state_height"),
        registration_height=_int(state, "registration_height"),
        requested_unlock_height=_int(state, "requested_unlock_height") or 0,
        total_contributed=_int(state, "total_contributed", high=2**63),
        staking_requirement=_int(state, "staking_requirement", high=2**63),
        version=_version(state, "master_node_version"),
        storage_version=_version(state, "storage_server_version"),
        belnet_version=_version(state, "belnet_version"),
    )


def parse_master_node_status(result: Dict[str, Any]) -> MasterNodeState:
    """Turn a get_master_node_status reply into MasterNodeState, or raise ValueError."""
    status = result.get("status")
    if status == "Not a master node":
        return MasterNodeState(is_master_node=False)
    if status != "OK":
        raise ValueError("daemon status is %s" % clean_text(status, 60))
    state = result.get("master_node_state")
    if not isinstance(state, dict):
        raise ValueError("reply has no master_node_state")
    return parse_master_node_entry(state)


def get_info(endpoint: Endpoint, timeout: float) -> RpcResult:
    return call(endpoint, "get_info", timeout=timeout)


def get_master_node_status(endpoint: Endpoint, timeout: float) -> RpcResult:
    return call(endpoint, "get_master_node_status", timeout=timeout)


def get_master_node_by_key(endpoint: Endpoint, pubkey: str, timeout: float) -> RpcResult:
    """Ask any node (a public one works) what it knows about one master node."""
    params = {
        "master_node_pubkeys": [pubkey],
        "fields": ["master_node_pubkey", "active", "funded", "last_uptime_proof", "registration_height", "height"],
    }
    return call(endpoint, "get_master_nodes", params=params, timeout=timeout, max_bytes=256 * 1024)
