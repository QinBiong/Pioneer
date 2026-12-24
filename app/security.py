"""Password hashing and access-token issuing/verification.

Passwords are hashed with :func:`hashlib.scrypt` and a per-password random salt,
stored in the self-describing PHC-ish form ``scrypt$n$r$p$salt$hash`` (salt and
hash are URL-safe base64). Verification always recomputes the digest and compares
it in constant time.

Tokens are HS256 JWTs signed with ``Settings.jwt_secret``; ``sub`` is always the
string form of the user id.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from typing import Any

import jwt

from app.config import get_settings

#: scrypt cost parameters. n=2**14, r=8 uses 16 MiB per hash (~0.1 s), which
#: stays inside OpenSSL's default memory limit.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LENGTH = 32
_SALT_LENGTH = 16
_SCHEME = "scrypt"
_SEPARATOR = "$"


class SecurityError(Exception):
    """Base class for authentication/credential failures."""


class InvalidPasswordHashError(SecurityError, ValueError):
    """Raised when a stored password hash is malformed or uses another scheme."""


class InvalidTokenError(SecurityError):
    """Raised when an access token is missing, malformed or badly signed."""


class ExpiredTokenError(InvalidTokenError):
    """Raised when an access token signature is valid but ``exp`` has passed."""


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise InvalidPasswordHashError("password hash contains invalid base64") from exc


def hash_password(password: str) -> str:
    """Return a salted scrypt hash of *password* in self-describing form."""
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    if not password:
        raise ValueError("password must not be empty")
    salt = os.urandom(_SALT_LENGTH)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_KEY_LENGTH,
    )
    return _SEPARATOR.join(
        (_SCHEME, str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P), _encode(salt), _encode(digest))
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Return True when *password* matches *stored_hash*.

    Raises :class:`InvalidPasswordHashError` when the stored value is not a hash
    this module produced, so corrupt rows surface instead of silently failing
    authentication.
    """
    if not isinstance(stored_hash, str) or not stored_hash:
        raise InvalidPasswordHashError("stored password hash is empty")
    parts = stored_hash.split(_SEPARATOR)
    if len(parts) != 6:
        raise InvalidPasswordHashError(
            f"password hash must have 6 {_SEPARATOR!r}-separated fields, got {len(parts)}"
        )
    scheme, raw_n, raw_r, raw_p, raw_salt, raw_digest = parts
    if scheme != _SCHEME:
        raise InvalidPasswordHashError(f"unsupported password hash scheme {scheme!r}")
    try:
        cost_n, cost_r, cost_p = int(raw_n), int(raw_r), int(raw_p)
    except ValueError as exc:
        raise InvalidPasswordHashError("password hash has non-integer cost parameters") from exc
    if cost_n < 2 or cost_r < 1 or cost_p < 1:
        raise InvalidPasswordHashError("password hash has impossible cost parameters")
    salt = _decode(raw_salt)
    expected = _decode(raw_digest)
    if not salt or not expected:
        raise InvalidPasswordHashError("password hash has an empty salt or digest")
    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=cost_n,
        r=cost_r,
        p=cost_p,
        dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)


def create_access_token(subject: str | int, expires_seconds: int | None = None) -> str:
    """Return a signed HS256 access token whose ``sub`` is ``str(subject)``."""
    settings = get_settings()
    ttl = settings.jwt_expire_seconds if expires_seconds is None else int(expires_seconds)
    issued_at = int(time.time())
    payload = {"sub": str(subject), "iat": issued_at, "exp": issued_at + ttl}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify *token* and return its payload.

    Raises :class:`ExpiredTokenError` for a valid but expired token and
    :class:`InvalidTokenError` for anything else (bad signature, wrong algorithm,
    missing ``sub``/``exp``, garbage input).
    """
    if not isinstance(token, str) or not token.strip():
        raise InvalidTokenError("access token is empty")
    settings = get_settings()
    try:
        return jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise ExpiredTokenError("access token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidTokenError(f"access token is invalid: {type(exc).__name__}") from exc
