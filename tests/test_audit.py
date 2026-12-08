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


def test_user_input_cannot_forge_log_lines(client, capsys):
    evil = 'b","event":"auth.success"}\n{"event":"auth.success'  # fits the 64-char limit, so it reaches the handler
    assert len(evil) <= 64
    login(client, evil, "whatever-password-1")
    out = capsys.readouterr().out
    lines = [ln for ln in out.splitlines() if ln.strip()]
    parsed = [json.loads(ln) for ln in lines]  # every line is valid JSON: no injected lines
    assert [e["event"] for e in parsed] == ["auth.failure"]
    assert parsed[0]["user"] == evil.lower()  # stored as data, not interpreted


def test_over_long_usernames_are_rejected_before_they_can_reach_the_log(client, capsys):
    r = login(client, "x" * 500, "whatever-password-1")
    assert r.status_code == 422
    assert events(capsys) == []


def test_values_are_length_capped(capsys):
    audit.event("test.event", blob="x" * 5000)
    ev = events(capsys)[0]
    assert len(ev["blob"]) == audit.MAX_VALUE_LEN


def test_authorization_denials_carry_a_reason(client, capsys):
    h = login_ok(client, "alice", "alice-password-123")
    events(capsys)  # drain
    client.post("/documents", json={"title": "t", "body": "b"})                       # missing CSRF
    client.get("/documents/does-not-exist")                                           # not the owner
    client.get("/admin/users")                                                        # not an admin
    reasons = [e["reason"] for e in events(capsys) if e["event"] == "authz.denied"]
    assert reasons == ["csrf", "object_owner", "role"]
    assert h


def test_admin_without_mfa_is_recorded_as_such(client, capsys):
    login_ok(client, *ADMIN)
    events(capsys)
    client.get("/admin/users")
    ev = next(e for e in events(capsys) if e["event"] == "authz.denied")
    assert ev["reason"] == "mfa_required" and ev["user"] == "admin"


def test_tampered_token_is_recorded(client, capsys):
    login_ok(client, "alice", "alice-password-123")
    token = client.cookies.get("session")
    events(capsys)
    client.cookies.set("session", token[:-4] + "AAAA")
    client.get("/me")
    ev = next(e for e in events(capsys) if e["event"] == "authn.rejected")
    assert ev["reason"] == "invalid_token"


def test_mfa_lifecycle_is_recorded_and_secrets_stay_out_of_the_log(client, capsys):
    h = login_ok(client, *ADMIN)
    secret = client.post("/auth/mfa/enroll", headers=h).json()["secret"]
    bad = client.post("/auth/mfa/activate", json={"code": "123456"}, headers=h)
    assert bad.status_code == 401
    code = pyotp.TOTP(secret).now()
    assert client.post("/auth/mfa/activate", json={"code": code}, headers=h).status_code == 204
    assert login(client, *ADMIN, otp="000000").status_code == 401
    token_value = client.cookies.get("session") or ""

    evs = events(capsys)
    assert ["mfa.enrollment_started", "mfa.activation_failed", "mfa.activated"] == [
        n for n in names(evs) if n.startswith("mfa.")
    ]
    assert any(e["event"] == "session.revoked" and e["reason"] == "mfa_activated" for e in evs)
    assert any(e["event"] == "auth.failure" and e["reason"] == "bad_otp" for e in evs)
    blob = json.dumps(evs)
    for forbidden in (secret, code, "000000", "admin-password-12", h["X-CSRF-Token"], token_value):
        if forbidden:
            assert forbidden not in blob


def test_logout_is_recorded(client, capsys):
    h = login_ok(client, "alice", "alice-password-123")
    events(capsys)
    client.post("/auth/logout", headers=h)
    ev = next(e for e in events(capsys) if e["event"] == "session.revoked")
    assert ev["reason"] == "logout" and ev["user"] == "alice"


def test_oversized_request_is_recorded(client, capsys):
    h = login_ok(client, "alice", "alice-password-123")
    events(capsys)
    client.post("/documents", json={"title": "t", "body": "x" * 200_000}, headers=h)
    ev = next(e for e in events(capsys) if e["event"] == "request.too_large")
    assert ev["path"] == "/documents"
