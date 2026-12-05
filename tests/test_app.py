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

