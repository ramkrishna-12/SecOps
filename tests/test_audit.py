"""The audit trail feeds the CloudWatch alarms (spec 13.2): events must fire, be valid JSON, and never leak secrets."""
import json

import pyotp

from app import audit

from .conftest import login, login_ok

ADMIN = ("admin", "admin-password-12")


def events(capsys) -> list[dict]:
    out = capsys.readouterr().out
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def names(evs):
    return [e["event"] for e in evs]


def test_failed_login_is_recorded_without_the_password(client, capsys):
    secret = "Sup3r-Secret-Pw-Value"
    login(client, "alice", secret)
    evs = events(capsys)
    failure = next(e for e in evs if e["event"] == "auth.failure")
    assert failure["reason"] == "bad_credentials" and failure["user"] == "alice" and failure["ip"]
    assert secret not in json.dumps(evs)

def test_successful_login_is_recorded(client, capsys):
    login_ok(client, "alice", "alice-password-123")
    ev = next(e for e in events(capsys) if e["event"] == "auth.success")
    assert ev["user"] == "alice" and ev["mfa"] is False


def test_rate_limiting_is_recorded_with_its_scope(client, capsys):
    for _ in range(6):
        login(client, "alice", "wrong-password-xx")
    limited = [e for e in events(capsys) if e["event"] == "auth.rate_limited"]
    assert limited and limited[0]["scope"] == "user" and limited[0]["user"] == "alice"
