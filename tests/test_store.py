"""Contract tests: both backends must behave identically."""
from app.store import UserRecord


def test_users_upsert_keeps_mfa_state(store):
    store.upsert_user("carol", "hash1", "user")
    store.set_pending_totp("carol", "enc-secret")
    store.enable_totp("carol", 100)
    store.upsert_user("carol", "hash2", "admin")  # e.g. password rotated from Secrets Manager
    u = store.get_user("carol")
    assert u == UserRecord("carol", "hash2", "admin", "enc-secret", True, 100)
    assert store.get_user("nobody") is None
    assert ("carol", "admin") in store.list_users()


def test_totp_step_is_strictly_increasing(store):
    store.upsert_user("dave", "h", "user")
    assert store.consume_totp_step("dave", 10) is True
    assert store.consume_totp_step("dave", 10) is False  # replay
    assert store.consume_totp_step("dave", 9) is False   # older
    assert store.consume_totp_step("dave", 11) is True


def test_documents_are_owner_scoped(store):
    store.upsert_user("erin", "h", "user")
    store.upsert_user("frank", "h", "user")
    d = store.create_document("erin", "t", "b")
    assert store.get_document(d)["owner"] == "erin"
    assert [x["id"] for x in store.list_documents("erin")] == [d]
    assert store.list_documents("frank") == []
    assert store.get_document("missing") is None


def test_revocation_roundtrip(store):
    assert store.is_token_revoked("j1") is False
    store.revoke_token("j1", 4_102_444_800)
    store.revoke_token("j1", 4_102_444_800)  # idempotent
    assert store.is_token_revoked("j1") is True
    assert store.is_token_revoked("j2") is False


def test_replace_totp_secret_changes_only_the_ciphertext(store):
    store.upsert_user("gina", "h", "user")
    store.set_pending_totp("gina", "enc-1")
    store.enable_totp("gina", 42)
    store.replace_totp_secret("gina", "enc-2")
    u = store.get_user("gina")
    assert u.totp_secret_enc == "enc-2" and u.totp_enabled is True and u.totp_last_step == 42
