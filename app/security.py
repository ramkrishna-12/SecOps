"""Security primitives: password hashing, session tokens, rate limiting."""
from __future__ import annotations

import secrets
import threading
import time
import uuid
from collections import defaultdict, deque

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .config import Settings
from .store import Store

ISSUER = "secure-devsecops-platform"
AUDIENCE = "secure-devsecops-platform-api"


class PasswordService:
    """Argon2id (argon2-cffi default). Never stores or logs plaintext."""

    def __init__(self) -> None:
        self._ph = PasswordHasher()
        # Verified for unknown users so response timing does not reveal valid usernames.
        self.dummy_hash = self._ph.hash("timing-equalisation-only")

    def hash(self, password: str) -> str:
        return self._ph.hash(password)

    def verify(self, pw_hash: str, password: str) -> bool:
        try:
            return self._ph.verify(pw_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
