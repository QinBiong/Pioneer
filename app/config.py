"""Application settings.

Settings are read from the environment and from an optional ``.env`` file in the
current working directory. Environment variables always win over ``.env``.

``DATABASE_URL`` and ``JWT_SECRET`` are credentials: the repr/str of
:class:`Settings` masks them so that logging or debugging output never leaks a
password or a signing key.
"""

from __future__ import annotations

import re
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

#: Fallback signing key used when ``JWT_SECRET`` is not set. It is public and
#: only usable for local development; production deployments must set
#: ``JWT_SECRET`` to a private random value.
DEV_JWT_SECRET = "insecure-development-only-jwt-secret-do-not-use-in-production"

_DSN_CREDENTIALS_RE = re.compile(
    r"^(?P<scheme>[a-z][a-z0-9+.\-]*://)(?P<user>[^:/@]*)"
    r"(?::(?P<password>[^@]*))?@(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)


def mask_secret_url(url: str) -> str:
    """Return *url* with its password replaced by ``***`` so it is log-safe.

    Strings without an embedded password are returned unchanged.
    """
    match = _DSN_CREDENTIALS_RE.match(url or "")
    if match is None or match["password"] is None:
        return url or ""
    return f"{match['scheme']}{match['user']}:***@{match['rest']}"


class Settings(BaseSettings):
    """Runtime configuration for the auth service."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    database_url: str = Field(min_length=1)
    jwt_secret: str = DEV_JWT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_expire_seconds: int = 3600
    db_schema: str = "public"

    @property
    def masked_database_url(self) -> str:
        """``DATABASE_URL`` with the password masked, safe for logs."""
        return mask_secret_url(self.database_url)

    @property
    def uses_dev_jwt_secret(self) -> bool:
        """True while the insecure development signing key is in use."""
        return self.jwt_secret == DEV_JWT_SECRET

    def __repr__(self) -> str:
        return (
            f"Settings(database_url='{self.masked_database_url}', jwt_secret='***',"
            f" jwt_algorithm='{self.jwt_algorithm}',"
            f" jwt_expire_seconds={self.jwt_expire_seconds},"
            f" db_schema='{self.db_schema}')"
        )

    __str__ = __repr__


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached :class:`Settings` instance.

    Call ``get_settings.cache_clear()`` after changing the environment (tests do
    this to point the app at a throwaway schema).
    """
    return Settings()
