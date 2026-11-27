"""RADIUS accounting packet parsing, validation and accumulation.

The module exposes the eight operations used by the accounting pipeline.  A
packet is represented as a dictionary with the keys session, seq, status,
octets, duration, time and auth.  A store is a dictionary owned by the caller
and may be shared by several sessions.

Accounting state is kept per session.  Packets are deduplicated by the
``(session, seq)`` pair, the authentication field is checked for every packet,
and the accumulated octets/duration for a session only ever move forward.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict, Iterable, List, Optional

__all__ = [
    "parse_packet",
    "verify_auth",
    "check_sequence",
    "check_pairing",
    "accumulate",
    "check_monotonic",
    "validate_packet",
    "acct_batch",
]

_VALID_STATUSES = ("start", "stop", "interim")
_AUTH_FIELDS = ("session", "seq", "status", "octets", "duration", "time")


def _as_text(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw)


def _as_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _session_key(value: Any) -> Optional[str]:
    """Return the canonical key used to identify a session."""
    if value is None:
        return None
    key = _as_text(value).strip()
    return key or None


def _entry(store: Dict[str, Any], session: str) -> Dict[str, Any]:
    sessions = store.setdefault("sessions", {})
    return sessions.setdefault(
        session,
        {
            "seqs": set(),
            "octets": 0,
            "duration": 0,
            "last": None,
            "open": False,
            "start": None,
        },
    )


def _auth_payload(packet: Dict[str, Any]) -> bytes:
    parts = [str(packet.get(name, "")) for name in _AUTH_FIELDS]
    return "|".join(parts).encode("utf-8")


def parse_packet(raw: Any) -> Dict[str, Any]:
    """Parse a semicolon separated accounting packet into a dictionary."""
    if isinstance(raw, dict):
        fields: Dict[str, Any] = {
            _as_text(key).strip().lower(): value for key, value in raw.items()
        }
    else:
        fields = {}
        for item in _as_text(raw).split(";"):
            item = item.strip()
            if not item or "=" not in item:
                continue
            key, value = item.split("=", 1)
            fields[key.strip().lower()] = value.strip()

    status = _as_text(fields.get("status", "")).strip().lower()
    if status not in _VALID_STATUSES:
        status = "unknown"

    return {
        "session": _session_key(fields.get("session")),
        "seq": _as_int(fields.get("seq")),
        "status": status,
        "octets": _as_int(fields.get("octets"), 0),
        "duration": _as_int(fields.get("duration"), 0),
        "time": _as_int(fields.get("time"), 0),
        "auth": _as_text(fields.get("auth", "")),
    }


def verify_auth(packet: Dict[str, Any], secret: Any) -> bool:
    """Return whether the packet authentication field is valid.

    The digest covers the accounting fields in their canonical order, so each
    packet (including a replay) is authenticated on its own.
    """
    if not isinstance(packet, dict):
        return False

    supplied = packet.get("auth")
    if supplied is None:
        return False

    if isinstance(secret, bytes):
        key = secret
    elif secret is None:
        return False
    else:
        key = _as_text(secret).encode("utf-8")

    expected = hmac.new(key, _auth_payload(packet), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, _as_text(supplied))


def check_sequence(store: Dict[str, Any], session: str, seq: Any) -> bool:
    """Return True exactly once for a sequence number.

    Sequence numbers are scoped to their session, so the same number may
    legitimately occur in two different sessions.
    """
    value = _as_int(seq)
    if value is None or value < 0:
        return False
    key = _session_key(session)
    if key is None:
        return False
    seen = _entry(store, key)["seqs"]
    if value in seen:
        return False
    seen.add(value)
    return True


def check_pairing(start: Optional[Dict[str, Any]], stop: Optional[Dict[str, Any]]) -> bool:
    """Return whether a stop packet can close the supplied start packet."""
    if not isinstance(start, dict) or not isinstance(stop, dict):
        return False
    if start.get("status") != "start" or stop.get("status") != "stop":
        return False
    if _session_key(start.get("session")) != _session_key(stop.get("session")):
        return False

    start_seq = _as_int(start.get("seq"))
    stop_seq = _as_int(stop.get("seq"))
    if start_seq is not None and stop_seq is not None and stop_seq < start_seq:
        return False

    start_time = _as_int(start.get("time"))
    stop_time = _as_int(stop.get("time"))
    if start_time is not None and stop_time is not None and stop_time < start_time:
        return False

    return True


def accumulate(store: Dict[str, Any], session: str, octets: Any) -> Dict[str, Any]:
    """Accumulate octets for one session and return its current snapshot."""
    amount = _as_int(octets, 0)
    if amount is None or amount < 0:
        # Traffic only moves forward: an invalid or negative delta is ignored.
        amount = 0
    key = _session_key(session) or ""
    entry = _entry(store, key)
    entry["octets"] = (entry.get("octets") or 0) + amount
    return {
        "session": key,
        "octets": entry["octets"],
        "duration": entry["duration"],
        "seqs": sorted(entry["seqs"]),
    }


def check_monotonic(prev: Optional[Dict[str, Any]], cur: Optional[Dict[str, Any]]) -> bool:
    """Return whether the current packet does not move backwards."""
    if not prev or not cur:
        return True
    prev_seq = _as_int(prev.get("seq"), 0) or 0
    cur_seq = _as_int(cur.get("seq"), 0) or 0
    prev_time = _as_int(prev.get("time"), 0) or 0
    cur_time = _as_int(cur.get("time"), 0) or 0
    return cur_seq >= prev_seq and cur_time >= prev_time


def validate_packet(packet: Dict[str, Any]) -> List[str]:
    """Return the list of contract problems found in a packet."""
    if not isinstance(packet, dict):
        return ["invalid_packet"]

    problems: List[str] = []
    if not packet.get("session"):
        problems.append("missing_session")
    if packet.get("status") not in _VALID_STATUSES:
        problems.append("unknown_status")
    return problems


def acct_batch(
    packets: Iterable[Dict[str, Any]], store: Dict[str, Any], secret: Any
) -> Dict[str, Any]:
    """Process a batch of accounting packets.

    The return value contains the number of accepted and rejected packets and
    a per-session snapshot of the resulting accounting state.  Every packet is
    authenticated and validated individually; a packet is counted at most once
    per session even when delivered repeatedly, start/stop packets must pair
    up, and every session keeps its own totals.
    """
    accepted = 0
    rejected = 0
    sessions: Dict[str, Dict[str, Any]] = {}

    for packet in packets:
        if not isinstance(packet, dict) or validate_packet(packet):
            rejected += 1
            continue
        if not verify_auth(packet, secret):
            rejected += 1
            continue

        session = _session_key(packet.get("session"))
        seq = _as_int(packet.get("seq"))
        octets = _as_int(packet.get("octets"), 0)
        duration = _as_int(packet.get("duration"), 0)
        if session is None or seq is None or seq < 0:
            rejected += 1
            continue
        if octets is None or duration is None or octets < 0 or duration < 0:
            # Counters only move forward; a negative delta is not billable.
            rejected += 1
            continue

        entry = _entry(store, session)
        status = packet.get("status")

        if not check_monotonic(entry.get("last"), packet):
            rejected += 1
            continue
        if status == "stop":
            if not entry.get("open") or not check_pairing(entry.get("start"), packet):
                rejected += 1
                continue
        elif status == "start":
            if entry.get("open"):
                # A second start without an intervening stop is unpaired.
                rejected += 1
                continue

        # Same (session, seq) must not be counted twice.
        if not check_sequence(store, session, seq):
            rejected += 1
            continue

        entry["octets"] = (entry.get("octets") or 0) + octets
        entry["duration"] = (entry.get("duration") or 0) + duration
        entry["last"] = packet
        if status == "start":
            entry["open"] = True
            entry["start"] = packet
        elif status == "stop":
            entry["open"] = False
            entry["start"] = None

        sessions[session] = {
            "octets": entry["octets"],
            "duration": entry["duration"],
            "open": entry.get("open", False),
        }
        accepted += 1

    return {"accepted": accepted, "rejected": rejected, "sessions": sessions}
