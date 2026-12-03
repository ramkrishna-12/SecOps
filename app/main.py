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

    # ---- authn / authz dependencies -------------------------------------
    def current_user(request: Request) -> Principal:
        token = request.cookies.get(COOKIE)
        if not token:
            raise HTTPException(status_code=401, detail="Not authenticated")
        try:
            claims = tokens.decode(token)
        except TokenError:
            raise HTTPException(status_code=401, detail="Not authenticated") from None
        if request.method not in SAFE_METHODS:
            supplied = request.headers.get("x-csrf-token", "")
            if not hmac.compare_digest(supplied, claims["csrf"]):
                raise HTTPException(status_code=403, detail="CSRF validation failed")
        user = store.get_user(claims["sub"])
        if user is None:
            raise HTTPException(status_code=401, detail="Not authenticated")
        # Role comes from the server-side store, not the token: changes apply immediately.
        return Principal(user.username, user.role, bool(claims["mfa"]), claims)

    def require_admin(p: Principal = Depends(current_user)) -> Principal:
        if p.role != "admin":
            raise HTTPException(status_code=403, detail="Forbidden")
        if not p.mfa:  # privileged functions need a session that passed a second factor
            raise HTTPException(status_code=403, detail="MFA required")
        return p

    def end_session(response: Response, p: Principal) -> None:
        tokens.revoke(p.claims)
        response.delete_cookie(COOKIE, path="/")
        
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

    @app.post("/auth/login")
    def login(body: LoginIn, request: Request, response: Response) -> dict:
        ip = request.client.host if request.client else "unknown"
        username = body.username.lower()
        try:
            limiter.hit(f"ip:{ip}", settings.login_limit_per_ip, 60)
            limiter.hit(f"user:{username}", settings.login_limit_per_user, 60)
        except RateLimitExceeded as exc:
            raise HTTPException(
                status_code=429, detail="Too many attempts", headers={"Retry-After": str(exc.retry_after)}
            ) from None
        user = store.get_user(username)
        ok = passwords.verify(user.password_hash if user else passwords.dummy_hash, body.password)
        if not (user and ok):
            # Identical response for unknown user and wrong password (no enumeration).
            raise HTTPException(status_code=401, detail="Invalid credentials")
        passed_mfa = False
        if user.totp_enabled and user.totp_secret_enc:
            if not body.otp:
                raise HTTPException(status_code=401, detail="MFA code required")
            try:
                step = mfa.match_step(mfa.decrypt(user.totp_secret_enc), body.otp)
            except MfaError:
                raise HTTPException(status_code=401, detail="Invalid credentials") from None
            if step is None or not store.consume_totp_step(user.username, step):  # replay-proof
                raise HTTPException(status_code=401, detail="Invalid credentials")
            passed_mfa = True
        token, csrf = tokens.issue(username, mfa=passed_mfa)
        response.set_cookie(
            COOKIE, token, max_age=settings.jwt_ttl_seconds, httponly=True,
            secure=settings.cookie_secure, samesite="strict", path="/",
        )
        return {"csrf_token": csrf, "expires_in": settings.jwt_ttl_seconds, "mfa": passed_mfa}

    @app.post("/auth/logout", status_code=204)
    def logout(response: Response, p: Principal = Depends(current_user)) -> Response:
        end_session(response, p)
        response.status_code = 204
        return response

    @app.post("/auth/mfa/enroll")
    def mfa_enroll(p: Principal = Depends(current_user)) -> dict:
        user = store.get_user(p.username)
        if user is None or user.totp_enabled:
            raise HTTPException(status_code=409, detail="MFA already enabled")
        secret = mfa.new_secret()
        store.set_pending_totp(p.username, mfa.encrypt(secret))
        return {"secret": secret, "otpauth_uri": mfa.provisioning_uri(p.username, secret)}

    @app.post("/auth/mfa/activate", status_code=204)
    def mfa_activate(body: OtpIn, response: Response, p: Principal = Depends(current_user)) -> Response:
        try:
            limiter.hit(f"mfa:{p.username}", settings.login_limit_per_user, 60)
        except RateLimitExceeded as exc:
            raise HTTPException(
                status_code=429, detail="Too many attempts", headers={"Retry-After": str(exc.retry_after)}
            ) from None
        user = store.get_user(p.username)
        if user is None or user.totp_enabled or not user.totp_secret_enc:
            raise HTTPException(status_code=409, detail="No pending MFA enrollment")
        try:
            step = mfa.match_step(mfa.decrypt(user.totp_secret_enc), body.code)
        except MfaError:
            raise HTTPException(status_code=409, detail="No pending MFA enrollment") from None
        if step is None:
            raise HTTPException(status_code=401, detail="Invalid code")
        store.enable_totp(p.username, step)
        end_session(response, p)  # force a fresh login that includes the second factor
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
    def get_document(doc_id: str, p: Principal = Depends(current_user)) -> dict:
        doc = store.get_document(doc_id)
        if doc is None or doc["owner"] != p.username:  # object-level authorisation, default deny
            raise HTTPException(status_code=403, detail="Forbidden")
        return {"id": doc["id"], "title": doc["title"], "body": doc["body"]}

    @app.get("/admin/users")
    def admin_users(_: Principal = Depends(require_admin)) -> list[dict]:
        return [{"username": n, "role": r} for n, r in store.list_users()]

    return app