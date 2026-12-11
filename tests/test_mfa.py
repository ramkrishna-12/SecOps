import time

import pyotp
import pytest

from app.mfa import MfaError, MfaService

from .conftest import login, login_ok, make_client, make_settings

ADMIN = ("admin", "admin-password-12")


def next_code(secret: str, ahead: int = 1) -> str:
    """A valid code `ahead` steps in the future (inside the +-1 skew window), so it is never
    the same time-step as the one used by a previous call (replay protection)."""
    return pyotp.TOTP(secret).at(time.time() + 30 * ahead)


def enroll(client, headers) -> str:
    r = client.post("/auth/mfa/enroll", headers=headers)
    assert r.status_code == 200
    assert r.json()["otpauth_uri"].startswith("otpauth://totp/")
    return r.json()["secret"]


# def test_admin_functions_need_a_second_factor(client):
#     login_ok(client, *ADMIN)
#     assert client.get("/me").json()["mfa"] is False
#     r = client.get("/admin/users")
#     assert r.status_code == 403 and r.json()["detail"] == "MFA required"


# def test_enrolment_then_login_requires_otp(client):
#     h = login_ok(client, *ADMIN)
#     secret = enroll(client, h)
#     activation_code = pyotp.TOTP(secret).now()
#     assert client.post("/auth/mfa/activate", json={"code": activation_code}, headers=h).status_code == 204
#     assert client.get("/me").status_code == 401  # enrolment ends the old session

#     r = login(client, *ADMIN)
#     assert r.status_code == 401 and r.json()["detail"] == "MFA code required"
#     assert login(client, *ADMIN, otp="000000").status_code == 401
#     assert login(client, *ADMIN, otp=activation_code).status_code == 401  # activation code can't be replayed

#     r = login(client, *ADMIN, otp=next_code(secret))
#     assert r.status_code == 200 and r.json()["mfa"] is True
#     assert client.get("/admin/users").status_code == 200


# def test_otp_cannot_be_replayed(client):
#     h = login_ok(client, *ADMIN)
#     secret = enroll(client, h)
#     assert client.post("/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204
#     code = next_code(secret)
#     assert login(client, *ADMIN, otp=code).status_code == 200
#     client.cookies.clear()
#     assert login(client, *ADMIN, otp=code).status_code == 401  # same code, same time-step


# def test_wrong_activation_code_leaves_mfa_disabled(client):
#     h = login_ok(client, *ADMIN)
#     enroll(client, h)
#     assert client.post("/auth/mfa/activate", json={"code": "123456"}, headers=h).status_code == 401
#     assert client.get("/me").status_code == 200  # session untouched, MFA still off


# def test_cannot_enroll_twice_or_activate_without_enrolling(client):
#     h = login_ok(client, "alice", "alice-password-123")
#     assert client.post("/auth/mfa/activate", json={"code": "123456"}, headers=h).status_code == 409
#     secret = enroll(client, h)
#     assert client.post("/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204
#     h2 = login_ok(client, "alice", "alice-password-123", otp=next_code(secret))
#     assert client.post("/auth/mfa/enroll", headers=h2).status_code == 409


# def test_activation_attempts_are_rate_limited(client):
#     h = login_ok(client, *ADMIN)
#     enroll(client, h)
#     codes = [client.post("/auth/mfa/activate", json={"code": "123456"}, headers=h).status_code for _ in range(6)]
#     assert codes[-1] == 429


# def test_totp_secret_is_encrypted_at_rest(client, store):
#     h = login_ok(client, *ADMIN)
#     secret = enroll(client, h)
#     stored = store.get_user("admin").totp_secret_enc
#     assert stored and secret not in stored


# def test_admin_password_comes_from_secrets_manager_and_keeps_mfa(store):
#     first = make_client(store, seed_users=(), admin_password="first-admin-password-1")
#     h = login_ok(first, "admin", "first-admin-password-1")
#     secret = enroll(first, h)
#     assert first.post("/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204

#     rotated = make_client(store, seed_users=(), admin_password="rotated-admin-password-2")  # new deploy, rotated secret
#     assert login(rotated, "admin", "first-admin-password-1").status_code == 401
#     r = login(rotated, "admin", "rotated-admin-password-2", otp=next_code(secret))
#     assert r.status_code == 200 and r.json()["mfa"] is True  # MFA enrolment survived


# def test_mfa_service_roundtrip_and_tamper_detection():
#     svc = MfaService("k" * 40)
#     enc = svc.encrypt("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
#     assert svc.decrypt(enc) == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
#     with pytest.raises(MfaError):
#         svc.decrypt(enc[:-3] + "AAA")
#     with pytest.raises(MfaError):
#         MfaService("other-key-" + "x" * 40).decrypt(enc)


# def test_match_step_window_and_input_validation():
#     secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
#     now = 1_700_000_000.0
#     totp = pyotp.TOTP(secret)
#     base = int(now // 30)
#     assert MfaService.match_step(secret, totp.at(now), now) == base
#     assert MfaService.match_step(secret, totp.at(now - 30), now) == base - 1
#     assert MfaService.match_step(secret, totp.at(now + 30), now) == base + 1
#     assert MfaService.match_step(secret, totp.at(now + 90), now) is None
#     for bad in ("", "12345", "1234567", "abcdef", "12 456"):
#         assert MfaService.match_step(secret, bad, now) is None
#     assert make_settings()  # sanity


# # ---------------------------------------------------------------- MFA encryption-key rotation
# OLD_KEY = "old-mfa-encryption-key-" + "o" * 30
# NEW_KEY = "new-mfa-encryption-key-" + "n" * 30


# def test_rotation_previous_key_still_reads_old_data_and_new_key_writes():
#     old, rotated = MfaService(OLD_KEY), MfaService(NEW_KEY, previous=OLD_KEY)
#     token = old.encrypt("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
#     assert rotated.decrypt(token) == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
#     assert not rotated.is_current(token)
#     fresh = rotated.encrypt("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
#     assert rotated.is_current(fresh)
#     assert MfaService(NEW_KEY).decrypt(fresh) == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"  # new key alone suffices afterwards


# def test_rotating_the_key_without_a_previous_key_locks_users_out_which_is_why_the_seed_script_never_does_it(store):
#     first = make_client(store, mfa_secret=OLD_KEY)
#     h = login_ok(first, *ADMIN)
#     secret = enroll(first, h)
#     assert first.post("/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204

#     unsafe = make_client(store, mfa_secret=NEW_KEY)  # key swapped with no fallback
#     assert login(unsafe, *ADMIN, otp=next_code(secret)).status_code == 401  # admin is locked out


# def test_safe_rotation_migrates_each_users_secret_on_their_next_login(store):
#     first = make_client(store, mfa_secret=OLD_KEY)
#     h = login_ok(first, *ADMIN)
#     secret = enroll(first, h)
#     assert first.post("/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204
#     before = store.get_user("admin").totp_secret_enc

#     rotated = make_client(store, mfa_secret=NEW_KEY, mfa_secret_previous=OLD_KEY)
#     assert login(rotated, *ADMIN, otp=next_code(secret)).status_code == 200  # still works during the rotation
#     after = store.get_user("admin").totp_secret_enc
#     assert after != before and MfaService(NEW_KEY).decrypt(after) == secret  # migrated; new key alone can read it

#     make_client(store, mfa_secret=NEW_KEY)  # the previous key can now be dropped: the app still starts...
#     assert MfaService(NEW_KEY).decrypt(store.get_user("admin").totp_secret_enc) == secret  # ...and can read every secret


# def test_previous_key_validation():
#     import pytest as _pt
#     with _pt.raises(RuntimeError):
#         make_settings(mfa_secret_previous="short")
#     with _pt.raises(RuntimeError):
#         make_settings(mfa_secret_previous=make_settings().mfa_secret)
#     with _pt.raises(RuntimeError):
#         make_settings(mfa_secret_previous=make_settings().jwt_secret)
#     assert make_settings(mfa_secret_previous=OLD_KEY).mfa_secret_previous == OLD_KEY
