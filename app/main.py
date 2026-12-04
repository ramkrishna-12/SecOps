"""API that exists to exercise the security controls (spec sections 8 and 9)."""
from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import audit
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


def client_ip(request: Request) -> str:
    # Behind the ALB uvicorn rewrites request.client from X-Forwarded-For, but ONLY for proxies listed
    # in FORWARDED_ALLOW_IPS (the public subnets). Anything else cannot spoof its address.
    return request.client.host if request.client else "unknown"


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
    mfa = MfaService(settings.mfa_secret, settings.mfa_secret_previous)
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
            audit.event("request.too_large", ip=client_ip(request), path=request.url.path, size=length)
            response: Response = JSONResponse({"detail": "Request too large"}, status_code=413)
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response

    # ---- authn / authz dependencies -------------------------------------
    def current_user(request: Request) -> Principal:
        token = request.cookies.get(COOKIE)
        if not token:
            raise HTTPException(status_code=401, detail="Not authenticated")
        try:
            claims = tokens.decode(token)
        except TokenError:
            audit.event("authn.rejected", reason="invalid_token", ip=client_ip(request), path=request.url.path)
            raise HTTPException(status_code=401, detail="Not authenticated") from None
        if request.method not in SAFE_METHODS:
            supplied = request.headers.get("x-csrf-token", "")
            if not hmac.compare_digest(supplied, claims["csrf"]):
                audit.event("authz.denied", reason="csrf", user=claims["sub"], ip=client_ip(request), path=request.url.path)
                raise HTTPException(status_code=403, detail="CSRF validation failed")
        user = store.get_user(claims["sub"])
        if user is None:
            raise HTTPException(status_code=401, detail="Not authenticated")
        # Role comes from the server-side store, not the token: changes apply immediately.
        return Principal(user.username, user.role, bool(claims["mfa"]), claims)

    def require_admin(request: Request, p: Principal = Depends(current_user)) -> Principal:
        if p.role != "admin":
            audit.event("authz.denied", reason="role", user=p.username, ip=client_ip(request), path=request.url.path)
            raise HTTPException(status_code=403, detail="Forbidden")
        if not p.mfa:  # privileged functions need a session that passed a second factor
            audit.event("authz.denied", reason="mfa_required", user=p.username, ip=client_ip(request), path=request.url.path)
            raise HTTPException(status_code=403, detail="MFA required")
        return p

    def end_session(response: Response, p: Principal, reason: str, request: Request) -> None:
        tokens.revoke(p.claims)
        response.delete_cookie(COOKIE, path="/")
        audit.event("session.revoked", reason=reason, user=p.username, ip=client_ip(request))

    # ---- routes ------------------------------------------------------------
    @app.get("/")
    def root() -> dict:
        return {"service": "secure-devsecops-platform"}

    @app.get("/healthz")  # liveness: the process is up
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")  # readiness: dependencies reachable. Used by the ALB and by the deploy gate.
    def readyz() -> dict:
        if not store.ping():
            raise HTTPException(status_code=503, detail="Not ready")
        return {"status": "ready"}

    def hit(key: str, limit: int, scope: str, user: str, ip: str) -> None:
        try:
            limiter.hit(key, limit, 60)
        except RateLimitExceeded as exc:
            audit.event("auth.rate_limited", scope=scope, user=user, ip=ip)
            raise HTTPException(
                status_code=429, detail="Too many attempts", headers={"Retry-After": str(exc.retry_after)}
            ) from None

    @app.post("/auth/login")
    def login(body: LoginIn, request: Request, response: Response) -> dict:
        ip = client_ip(request)
        username = body.username.lower()
        hit(f"ip:{ip}", settings.login_limit_per_ip, "ip", username, ip)
        hit(f"user:{username}", settings.login_limit_per_user, "user", username, ip)
        user = store.get_user(username)
        ok = passwords.verify(user.password_hash if user else passwords.dummy_hash, body.password)
        if not (user and ok):
            # Identical response for unknown user and wrong password (no enumeration)...
            audit.event("auth.failure", reason="bad_credentials", user=username, ip=ip)  # ...but the log tells defenders
            raise HTTPException(status_code=401, detail="Invalid credentials")
        passed_mfa = False
        if user.totp_enabled and user.totp_secret_enc:
            if not body.otp:
                audit.event("auth.failure", reason="mfa_required", user=username, ip=ip)
                raise HTTPException(status_code=401, detail="MFA code required")
            try:
                totp_secret = mfa.decrypt(user.totp_secret_enc)
                step = mfa.match_step(totp_secret, body.otp)
            except MfaError:
                audit.event("auth.failure", reason="mfa_secret_unreadable", user=username, ip=ip)
                raise HTTPException(status_code=401, detail="Invalid credentials") from None
            if step is None or not store.consume_totp_step(user.username, step):  # replay-proof
                audit.event("auth.failure", reason="bad_otp", user=username, ip=ip)
                raise HTTPException(status_code=401, detail="Invalid credentials")
            passed_mfa = True
            if not mfa.is_current(user.totp_secret_enc):  # written under the previous key: migrate it now
                store.replace_totp_secret(user.username, mfa.encrypt(totp_secret))
                audit.event("mfa.secret_reencrypted", user=username, ip=ip)
        token, csrf = tokens.issue(username, mfa=passed_mfa)
        audit.event("auth.success", user=username, ip=ip, mfa=passed_mfa)
        response.set_cookie(
            COOKIE, token, max_age=settings.jwt_ttl_seconds, httponly=True,
            secure=settings.cookie_secure, samesite="strict", path="/",
        )
        return {"csrf_token": csrf, "expires_in": settings.jwt_ttl_seconds, "mfa": passed_mfa}

    @app.post("/auth/logout", status_code=204)
    def logout(request: Request, response: Response, p: Principal = Depends(current_user)) -> Response:
        end_session(response, p, "logout", request)
        response.status_code = 204
        return response

    @app.post("/auth/mfa/enroll")
    def mfa_enroll(request: Request, p: Principal = Depends(current_user)) -> dict:
        user = store.get_user(p.username)
        if user is None or user.totp_enabled:
            raise HTTPException(status_code=409, detail="MFA already enabled")
        secret = mfa.new_secret()
        store.set_pending_totp(p.username, mfa.encrypt(secret))
        audit.event("mfa.enrollment_started", user=p.username, ip=client_ip(request))
        return {"secret": secret, "otpauth_uri": mfa.provisioning_uri(p.username, secret)}

    @app.post("/auth/mfa/activate", status_code=204)
    def mfa_activate(
        body: OtpIn, request: Request, response: Response, p: Principal = Depends(current_user)
    ) -> Response:
        hit(f"mfa:{p.username}", settings.login_limit_per_user, "mfa", p.username, client_ip(request))
        user = store.get_user(p.username)
        if user is None or user.totp_enabled or not user.totp_secret_enc:
            raise HTTPException(status_code=409, detail="No pending MFA enrollment")
        try:
            step = mfa.match_step(mfa.decrypt(user.totp_secret_enc), body.code)
        except MfaError:
            raise HTTPException(status_code=409, detail="No pending MFA enrollment") from None
        if step is None:
            audit.event("mfa.activation_failed", user=p.username, ip=client_ip(request))
            raise HTTPException(status_code=401, detail="Invalid code")
        store.enable_totp(p.username, step)
        audit.event("mfa.activated", user=p.username, ip=client_ip(request))
        end_session(response, p, "mfa_activated", request)  # force a fresh login that includes the second factor
        response.status_code = 204
        return response

    @app.get("/me")
    def me(p: Principal = Depends(current_user)) -> dict:
        return {"username": p.username, "role": p.role, "mfa": p.mfa}

    @app.post("/documents", status_code=201)
    def create_document(doc: DocIn, p: Principal = Depends(current_user)) -> dict:
        return {"id": store.create_document(p.username, doc.title, doc.body)}

    @app.get("/documents")
    def list_documents(p: Principal = Depends(current_user)) -> list[dict]:
        return [{"id": d["id"], "title": d["title"]} for d in store.list_documents(p.username)]

    @app.get("/documents/{doc_id}")
    def get_document(doc_id: str, request: Request, p: Principal = Depends(current_user)) -> dict:
        doc = store.get_document(doc_id)
        if doc is None or doc["owner"] != p.username:  # object-level authorisation, default deny
            audit.event("authz.denied", reason="object_owner", user=p.username, ip=client_ip(request), path="/documents/{id}")
            raise HTTPException(status_code=403, detail="Forbidden")
        return {"id": doc["id"], "title": doc["title"], "body": doc["body"]}

    @app.get("/admin/users")
    def admin_users(_: Principal = Depends(require_admin)) -> list[dict]:
        return [{"username": n, "role": r} for n, r in store.list_users()]

    return app
