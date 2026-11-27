import hashlib
import hmac

from racct import (
    accumulate,
    acct_batch,
    parse_packet,
    verify_auth,
)

SECRET = "radius-shared-secret"
AUTH_FIELDS = ("session", "seq", "status", "octets", "duration", "time")


def sign(packet, secret=SECRET):
    payload = "|".join(str(packet.get(name, "")) for name in AUTH_FIELDS).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def packet(
    session="s1",
    seq=1,
    status="start",
    octets=100,
    duration=10,
    time=1000,
    secret=SECRET,
):
    result = {
        "session": session,
        "seq": seq,
        "status": status,
        "octets": octets,
        "duration": duration,
        "time": time,
    }
    result["auth"] = sign(result, secret)
    return result


def test_parse_packet_reads_required_fields():
    parsed = parse_packet(
        b"session=s1;seq=7;status=stop;octets=120;duration=30;"
        b"time=1700000000;auth=abc"
    )
    assert parsed["session"] == "s1"
    assert parsed["seq"] == 7
    assert parsed["status"] == "stop"
    assert parsed["octets"] == 120
    assert parsed["duration"] == 30
    assert parsed["time"] == 1700000000

    missing_session = parse_packet(
        b"seq=8;status=start;octets=1;duration=1;time=10;auth=x"
    )
    assert missing_session["session"] is None

    unknown = parse_packet(
        b"session=s1;seq=9;status=mystery;octets=1;duration=1;time=11;auth=x"
    )
    assert unknown["status"] == "unknown"


def test_verify_auth_rejects_tampering():
    valid = packet()
    assert verify_auth(valid, SECRET) is True

    tampered = dict(valid)
    tampered["octets"] = 101
    assert verify_auth(tampered, SECRET) is False


def test_duplicate_packet_is_counted_once():
    start = packet(seq=10, octets=100)
    duplicate = packet(seq=11, status="interim", octets=40)
    result = acct_batch([start, duplicate, duplicate], {}, SECRET)

    assert result["accepted"] == 2
    assert result["rejected"] == 1
    assert result["sessions"]["s1"]["octets"] == 140


def test_accumulate_sums_octets():
    store = {}
    first = accumulate(store, "s1", 100)
    second = accumulate(store, "s1", 50)

    assert first["octets"] == 100
    assert second["octets"] == 150


def test_batch_keeps_two_sessions_independent():
    first = packet(session="alpha", seq=1, octets=10)
    second = packet(session="beta", seq=1, octets=20)

    result = acct_batch([first, second], {}, SECRET)

    assert result["accepted"] == 2
    assert result["sessions"]["alpha"]["octets"] == 10
    assert result["sessions"]["beta"]["octets"] == 20