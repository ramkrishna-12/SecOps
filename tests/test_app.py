import pytest
from fastapi.testclient import TestClient

from app.config import SeedUser, Settings
from app.security import RateLimiter, RateLimitExceeded, TokenError, TokenService
from app.store import MemoryStore

from .conftest import login, login_ok, make_client, make_settings


def test_healthz_and_headers(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "strict-transport-security" in r.headers
    assert r.headers["cache-control"] == "no-store"


def test_readyz_reports_dependency_health(client, store, monkeypatch):
    assert client.get("/readyz").status_code == 200
    monkeypatch.setattr(store, "ping", lambda: False)
    assert client.get("/readyz").status_code == 503


def test_api_docs_are_not_exposed(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_login_sets_hardened_cookie(client):
    r = login(client, "alice", "alice-password-123")
    cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 200
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie


def test_login_does_not_enumerate_users(client):
    unknown = login(client, "nobody", "whatever-password")
    wrong_pw = login(client, "alice", "wrong-password-xx")
    assert unknown.status_code == wrong_pw.status_code == 401
    assert unknown.json() == wrong_pw.json()


def test_sql_injection_in_username_is_just_a_failed_login(client):
    assert login(client, "' OR '1'='1' --", "whatever-password").status_code == 401
    assert login(client, "alice'; DROP TABLE users; --", "whatever-password").status_code == 401
    assert login(client, "alice", "alice-password-123").status_code == 200  # table still there


def test_brute_force_is_rate_limited(client):
    codes = [login(client, "alice", "wrong-password-xx").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5
    assert codes[5] == 429


def test_protected_routes_require_authentication(client):
    for path in ("/me", "/documents", "/admin/users"):
        assert client.get(path).status_code == 401


def test_logout_revokes_the_session(client):
    h = login_ok(client, "alice", "alice-password-123")
    token = client.cookies.get("session")
    assert client.get("/me").status_code == 200
    assert client.post("/auth/logout", headers=h).status_code == 204
    client.cookies.set("session", token)  # replay the stolen/old token
    assert client.get("/me").status_code == 401


def test_logout_is_honoured_by_every_instance(store):
    """Two app instances sharing one database: revoking on A must take effect on B."""
    a, b = make_client(store), make_client(store)
    h = login_ok(a, "alice", "alice-password-123")
    b.cookies.set("session", a.cookies.get("session"))
    assert b.get("/me").status_code == 200
    assert a.post("/auth/logout", headers=h).status_code == 204
    assert b.get("/me").status_code == 401


def test_tampered_token_is_rejected(client):
    login_ok(client, "alice", "alice-password-123")
    token = client.cookies.get("session")
    client.cookies.set("session", token[:-4] + "AAAA")
    assert client.get("/me").status_code == 401


def test_csrf_header_required_for_state_changes(client):
    h = login_ok(client, "alice", "alice-password-123")
    payload = {"title": "t", "body": "b"}
    assert client.post("/documents", json=payload).status_code == 403
    assert client.post("/documents", json=payload, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/documents", json=payload, headers=h).status_code == 201


def test_users_cannot_read_each_others_documents(store):
    alice, bob = make_client(store), make_client(store)
    ha = login_ok(alice, "alice", "alice-password-123")
    login_ok(bob, "bob", "bob-password-1234")
    doc_id = alice.post("/documents", json={"title": "secret", "body": "x"}, headers=ha).json()["id"]
    assert alice.get(f"/documents/{doc_id}").status_code == 200
    assert bob.get(f"/documents/{doc_id}").status_code == 403
    assert bob.get("/documents").json() == []


def test_oversized_body_is_rejected(client):
    h = login_ok(client, "alice", "alice-password-123")
    big = {"title": "t", "body": "x" * 200_000}
    assert client.post("/documents", json=big, headers=h).status_code == 413


def test_cors_only_allows_configured_origins(store):
    c = make_client(store, cors_origins=("https://app.example.com",))
    ok = c.get("/healthz", headers={"Origin": "https://app.example.com"})
    bad = c.get("/healthz", headers={"Origin": "https://evil.example"})
    assert ok.headers.get("access-control-allow-origin") == "https://app.example.com"
    assert "access-control-allow-origin" not in bad.headers


def test_expired_token_is_rejected():
    svc = TokenService(make_settings(jwt_ttl_seconds=60), MemoryStore())
    token, _ = svc.issue("alice", mfa=False, now=1_000_000)  # long expired
    with pytest.raises(TokenError):
        svc.decode(token)


def test_token_signed_with_other_key_is_rejected():
    st = MemoryStore()
    a = TokenService(make_settings(), st)
    b = TokenService(make_settings(jwt_secret="a-completely-different-signing-key-9876543210"), st)
    token, _ = a.issue("alice", mfa=False)
    with pytest.raises(TokenError):
        b.decode(token)


def test_rate_limiter_window_expires():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    rl.hit("k", 2, 60)
    rl.hit("k", 2, 60)
    with pytest.raises(RateLimitExceeded):
        rl.hit("k", 2, 60)
    now[0] = 61
    rl.hit("k", 2, 60)


@pytest.mark.parametrize("secret", ["", "short"])
def test_app_refuses_to_start_with_weak_jwt_secret(secret):
    with pytest.raises(RuntimeError):
        make_settings(jwt_secret=secret)


def test_app_refuses_to_start_with_weak_or_duplicate_mfa_secret():
    with pytest.raises(RuntimeError):
        make_settings(mfa_secret="short")
    same = "the-very-same-secret-used-twice-0123456789"
    with pytest.raises(RuntimeError):
        make_settings(jwt_secret=same, mfa_secret=same)


def test_from_env_fails_closed_without_secrets(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        Settings.from_env()


def test_seed_users_require_strong_passwords():
    with pytest.raises(RuntimeError):
        make_settings(seed_users=(SeedUser("a", "short", "user"),))
    with pytest.raises(RuntimeError):
        make_settings(admin_password="short")


def test_database_required_when_configured_so(monkeypatch):
    with pytest.raises(RuntimeError):
        make_settings(require_database=True)  # no silent fallback to in-memory in staging/production
    for k, v in {
        "JWT_SECRET": "j" * 40, "MFA_ENCRYPTION_SECRET": "m" * 40, "REQUIRE_DATABASE": "true",
        "DB_HOST": "db.internal", "DB_USER": "u", "DB_PASSWORD": "p" * 20,
    }.items():
        monkeypatch.setenv(k, v)
    s = Settings.from_env()
    assert s.database and s.database.host == "db.internal" and s.database.sslmode == "require"
