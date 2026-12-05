import os

import pytest
from fastapi.testclient import TestClient

from app.config import SeedUser, Settings
from app.main import create_app
from app.store import MemoryStore, PostgresStore

SEEDS = (
    SeedUser("alice", "alice-password-123", "user"),
    SeedUser("bob", "bob-password-1234", "user"),
    SeedUser("admin", "admin-password-12", "admin"),
)


def make_settings(**overrides) -> Settings:
    base = dict(
        jwt_secret="unit-test-only-signing-key-0123456789ab",
        mfa_secret="unit-test-only-mfa-secret-key-0123456789",
        seed_users=SEEDS,
    )
    base.update(overrides)
    return Settings(**base)


def make_client(store, **overrides) -> TestClient:
    # https base_url so Secure cookies are sent back, like a real browser would.
    return TestClient(create_app(make_settings(**overrides), store), base_url="https://testserver")


@pytest.fixture(scope="session")
def pg_uri(tmp_path_factory):
    """A real PostgreSQL: CI provides TEST_DATABASE_URL; locally `pip install pgserver` is enough."""
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        yield url
        return
    try:
        import pgserver
    except ImportError:
        if os.environ.get("REQUIRE_POSTGRES_TESTS") == "1":
            pytest.fail("REQUIRE_POSTGRES_TESTS=1 but no PostgreSQL is available (fail closed)")
        pytest.skip("no PostgreSQL available locally")
    srv = pgserver.get_server(tmp_path_factory.mktemp("pg"))
    yield srv.get_uri()
    srv.cleanup()


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    """Every test that uses this runs against BOTH backends."""
    if request.param == "memory":
        yield MemoryStore()
        return
    s = PostgresStore(request.getfixturevalue("pg_uri"))
    s.init()
    with s._pool.connection() as conn:
        conn.execute("TRUNCATE users, documents, revoked_tokens CASCADE")
    yield s
    s.close()


@pytest.fixture
def client(store) -> TestClient:
    return make_client(store)


def login(client: TestClient, user: str, password: str, otp: str | None = None):
    body = {"username": user, "password": password}
    if otp is not None:
        body["otp"] = otp
    return client.post("/auth/login", json=body)


def login_ok(client: TestClient, user: str, password: str, otp: str | None = None) -> dict:
    r = login(client, user, password, otp)
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}
