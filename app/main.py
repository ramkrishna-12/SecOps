"""API that exists to exercise the security controls (spec sections 8 and 9)."""
from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .config import Settings
from .mfa import MfaError, MfaService
from .security import PasswordService, RateLimiter, RateLimitExceeded, TokenError, TokenService
from .store import Store, build_store

COOKIE = "session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: str | None = Field(default=None, pattern=r"^\d{6}$")


class OtpIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class DocIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(max_length=10_000)


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    mfa: bool
    claims: dict


def create_app(settings: Settings | None = None, store: Store | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or build_store(settings.database)
    passwords = PasswordService()
    tokens = TokenService(settings, store)
    mfa = MfaService(settings.mfa_secret)
    limiter = RateLimiter()

    store.init()
    for u in settings.seed_users:
        store.upsert_user(u.username, passwords.hash(u.password), u.role)
    if settings.admin_password:  # Secrets Manager is the source of truth for the admin password
        store.upsert_user(settings.admin_username, passwords.hash(settings.admin_password), "admin")

    # Interactive docs/openapi disabled: no unauthenticated API map in production.
    app = FastAPI(title="secure-devsecops-platform", docs_url=None, redoc_url=None, openapi_url=None)

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),  # explicit allow-list, never "*"
            allow_credentials=True,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    @app.middleware("http")
    async def body_limit_and_headers(request: Request, call_next):
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > settings.max_body_bytes):
            response: Response = JSONResponse({"detail": "Request too large"}, status_code=413)
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response