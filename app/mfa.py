"""TOTP (RFC 6238) multi-factor authentication for privileged users.

* Secrets are encrypted at rest (Fernet) with a key derived from MFA_ENCRYPTION_SECRET.
* A code is accepted once: the matched time-step is recorded and must strictly increase (replay protection).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken, MultiFernet

STEP_SECONDS = 30
ISSUER = "SecureDevSecOps"


class MfaError(Exception):
    pass


def _derive(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


class MfaService:
    """Encrypts TOTP secrets at rest. Supports key rotation: new data is encrypted with `secret`; data written
    under `previous` can still be read (and is re-encrypted on the user's next successful login)."""

    def __init__(self, secret: str, previous: str | None = None) -> None:
        self._current = _derive(secret)
        keys = [self._current] + ([_derive(previous)] if previous else [])
        self._multi = MultiFernet(keys)

    def is_current(self, token: str) -> bool:
        try:
            self._current.decrypt(token.encode())
            return True
        except InvalidToken:
            return False

    @staticmethod
    def new_secret() -> str:
        return pyotp.random_base32()

    def encrypt(self, totp_secret: str) -> str:
        return self._multi.encrypt(totp_secret.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._multi.decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise MfaError("stored MFA secret cannot be decrypted") from exc

    @staticmethod
    def provisioning_uri(username: str, totp_secret: str) -> str:
        return pyotp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name=ISSUER)

    @staticmethod
    def match_step(totp_secret: str, code: str, now: float | None = None) -> int | None:
        """Return the matching time-step (allowing +-1 step of clock skew) or None."""
        if not (code.isdigit() and len(code) == 6):
            return None
        now = time.time() if now is None else now
        base = int(now // STEP_SECONDS)
        totp = pyotp.TOTP(totp_secret)
        matched: int | None = None
        for step in (base - 1, base, base + 1):  # no early exit
            if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
                matched = step
        return matched
