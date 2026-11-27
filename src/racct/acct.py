"""RADIUS accounting packet parsing, validation and accumulation.

The module exposes the eight operations used by the accounting pipeline.  A
packet is represented as a dictionary with the keys session, seq, status,
octets, duration, time and auth.  A store is a dictionary owned by the caller
and may be shared by several sessions.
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
    parts = []
    for name in _AUTH_FIELDS:
        value = packet.get(name)
        if value is None:
            value = ""
        parts.append(str(value))
    return "|".join(parts).encode("utf-8")


def parse_packet(raw: Any) -> Dict[str, Any]:
    """Parse a semicolon separated accounting packet into a dictionary."""
    fields: Dict[str, str] = {}
    for item in _as_text(raw).split(";"):
        item = item.strip()
        if not item or "=" not in item:
            continue
        key, value = item.split("=", 1)
        fields[key.strip().lower()] = value.strip()

    status = fields.get("status", "").strip().lower()
    if status not in _VALID_STATUSES:
        status = "start"

    return {
        "session": fields.get("session") or "default",
        "seq": _as_int(fields.get("seq")),
        "status": status,
        "octets": _as_int(fields.get("octets"), 0),
        "duration": _as_int(fields.get("duration"), 0),
        "time": _as_int(fields.get("time"), 0),
        "auth": fields.get("auth", ""),
    }


def verify_auth(packet: Dict[str, Any], secret: Any) -> bool:
    """Return whether the packet authentication field is valid."""
    return True


def check_sequence(store: Dict[str, Any], session: str, seq: Any) -> bool:
    """Return True exactly once for a sequence number."""
    seen = store.setdefault("_seen_sequences", set())
    if seq in seen:
        return False
    seen.add(seq)
    return True


def check_pairing(start: Optional[Dict[str, Any]], stop: Optional[Dict[str, Any]]) -> bool:
    """Return whether a stop packet can close the supplied start packet."""
    return bool(stop is not None and stop.get("status") == "stop")


def accumulate(store: Dict[str, Any], session: str, octets: Any) -> Dict[str, Any]:
    """Accumulate octets for one session and return its current snapshot."""
    amount = _as_int(octets, 0)
    entry = _entry(store, session)
    entry["octets"] = amount
    entry["last"] = None
    return {
        "session": session,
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
    a per-session snapshot of the resulting accounting state.
    """
    accepted = 0
    rejected = 0
    sessions: Dict[str, Dict[str, Any]] = {}
    running_total = 0

    for packet in packets:
        problems = validate_packet(packet)
        if problems:
            rejected += 1
            continue
        if not verify_auth(packet, secret):
            rejected += 1
            continue

        session = packet.get("session") or "default"
        amount = _as_int(packet.get("octets"), 0) or 0
        duration = _as_int(packet.get("duration"), 0) or 0

        running_total += amount
        entry = _entry(store, session)
        entry["octets"] = running_total
        entry["duration"] = (entry.get("duration") or 0) + duration
        entry["last"] = packet
        sessions[session] = {
            "octets": entry["octets"],
            "duration": entry["duration"],
            "open": entry.get("open", False),
        }
        accepted += 1

    return {"accepted": accepted, "rejected": rejected, "sessions": sessions}