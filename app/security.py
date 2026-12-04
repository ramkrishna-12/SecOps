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


class TokenError(Exception):
    pass


class TokenService:
    """Short-lived signed session tokens; revocation is shared through the store."""

    def __init__(self, settings: Settings, store: Store) -> None:
        self._s = settings
        self._store = store

    def issue(self, username: str, mfa: bool, now: float | None = None) -> tuple[str, str]:
        now = now if now is not None else time.time()
        csrf = secrets.token_urlsafe(24)
        claims = {
            "sub": username,
            "jti": uuid.uuid4().hex,  # fresh session id on every login (rotation)
            "csrf": csrf,
            "mfa": bool(mfa),  # did THIS session pass a second factor?
            "iat": int(now),
            "exp": int(now) + self._s.jwt_ttl_seconds,
            "iss": ISSUER,
            "aud": AUDIENCE,
        }
        return jwt.encode(claims, self._s.jwt_secret, algorithm="HS256"), csrf

    def decode(self, token: str) -> dict:
        try:
            claims = jwt.decode(
                token,
                self._s.jwt_secret,
                algorithms=["HS256"],  # pinned: no alg confusion / "none"
                issuer=ISSUER,
                audience=AUDIENCE,
                options={"require": ["exp", "iat", "sub", "jti", "csrf", "mfa"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenError("invalid token") from exc
        if self._store.is_token_revoked(claims["jti"]):
            raise TokenError("revoked token")
        return claims

    def revoke(self, claims: dict) -> None:
        self._store.revoke_token(claims["jti"], float(claims["exp"]))


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__("rate limit exceeded")
        self.retry_after = retry_after


class RateLimiter:
    """In-memory sliding window. Single-instance only - see docs/controls-matrix.md
    (Phase 3 moves this to WAF rate-based rules + a shared store)."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_s: int) -> None:
        now = self._clock()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                raise RateLimitExceeded(int(window_s - (now - q[0])) + 1)
            q.append(now)
