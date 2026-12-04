"""Runtime configuration.

Fail closed: the application refuses to start with missing/weak secrets, or without a
database when one is required. Secrets are only ever read from the environment (injected at
deploy time from AWS Secrets Manager) - never from files baked into the image.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

MIN_SECRET_LEN = 32
MIN_PASSWORD_LEN = 12
ROLES = {"user", "admin"}


@dataclass(frozen=True)
class SeedUser:
    username: str
    password: str
    role: str


@dataclass(frozen=True)
class DatabaseConfig:
    host: str
    name: str
    user: str
    password: str
    port: int = 5432
    sslmode: str = "require"  # RDS enforces TLS (rds.force_ssl=1); see docs/TODO.md for verify-full


@dataclass(frozen=True)
class Settings:
    jwt_secret: str
    mfa_secret: str  # derives the key that encrypts TOTP secrets at rest
    jwt_ttl_seconds: int = 900  # short-lived sessions (15 min)
    cookie_secure: bool = True
    cors_origins: tuple[str, ...] = ()
    max_body_bytes: int = 65_536
    login_limit_per_ip: int = 10  # per minute
    login_limit_per_user: int = 5  # per minute
    seed_users: tuple[SeedUser, ...] = field(default_factory=tuple)
    database: DatabaseConfig | None = None
    require_database: bool = False  # staging/production set this: no silent in-memory fallback
    admin_username: str = "admin"
    mfa_secret_previous: str | None = None  # set only during an MFA key rotation
    admin_password: str | None = None  # source of truth is Secrets Manager

    def __post_init__(self) -> None:
        if len(self.jwt_secret) < MIN_SECRET_LEN:
            raise RuntimeError(f"JWT_SECRET must be set and at least {MIN_SECRET_LEN} characters")
        if len(self.mfa_secret) < MIN_SECRET_LEN:
            raise RuntimeError(f"MFA_ENCRYPTION_SECRET must be set and at least {MIN_SECRET_LEN} characters")
        if self.jwt_secret == self.mfa_secret:
            raise RuntimeError("JWT_SECRET and MFA_ENCRYPTION_SECRET must be different")
        if self.mfa_secret_previous is not None:
            if len(self.mfa_secret_previous) < MIN_SECRET_LEN:
                raise RuntimeError(f"MFA_ENCRYPTION_SECRET_PREVIOUS must be at least {MIN_SECRET_LEN} characters")
            if self.mfa_secret_previous in (self.mfa_secret, self.jwt_secret):
                raise RuntimeError("MFA_ENCRYPTION_SECRET_PREVIOUS must differ from the current MFA and JWT secrets")
        if self.require_database and self.database is None:
            raise RuntimeError("a database is required in this environment but DB_HOST is not configured")
        if self.admin_password is not None and len(self.admin_password) < MIN_PASSWORD_LEN:
            raise RuntimeError(f"ADMIN_PASSWORD must be at least {MIN_PASSWORD_LEN} characters")
        for u in self.seed_users:
            if u.role not in ROLES:
                raise RuntimeError("seed user has an invalid role")
            if len(u.password) < MIN_PASSWORD_LEN:
                raise RuntimeError(f"seed passwords must be at least {MIN_PASSWORD_LEN} characters")

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        seeds = tuple(
            SeedUser(u["username"].lower(), u["password"], u["role"])
            for u in json.loads(env.get("SEED_USERS", "[]"))
        )
        origins = tuple(o.strip() for o in env.get("CORS_ORIGINS", "").split(",") if o.strip())
        database = None
        if env.get("DB_HOST"):
            database = DatabaseConfig(
                host=env["DB_HOST"],
                port=int(env.get("DB_PORT", "5432")),
                name=env.get("DB_NAME", "app"),
                user=env["DB_USER"],
                password=env["DB_PASSWORD"],
                sslmode=env.get("DB_SSLMODE", "require"),
            )
        return cls(
            jwt_secret=env.get("JWT_SECRET", ""),
            mfa_secret=env.get("MFA_ENCRYPTION_SECRET", ""),
            jwt_ttl_seconds=int(env.get("JWT_TTL_SECONDS", "900")),
            cookie_secure=env.get("COOKIE_SECURE", "true").lower() == "true",
            cors_origins=origins,
            max_body_bytes=int(env.get("MAX_BODY_BYTES", "65536")),
            seed_users=seeds,
            database=database,
            require_database=env.get("REQUIRE_DATABASE", "false").lower() == "true",
            admin_username=env.get("ADMIN_USERNAME", "admin").lower(),
            mfa_secret_previous=env.get("MFA_ENCRYPTION_SECRET_PREVIOUS") or None,
            admin_password=env.get("ADMIN_PASSWORD") or None,
        )
