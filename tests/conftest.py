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

