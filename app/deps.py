"""Authentication dependencies and the user lookups they rely on.

``authenticate_request`` is the single place where an incoming request is
authenticated: it reads the `Authorization: Bearer <token>` header, verifies the
JWT and loads the matching user row. ``get_current_user`` is the dependency
that protected endpoints declare, so every protected route shares exactly the
same validation logic and the same 401 behaviour.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated

import asyncpg
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.db import DatabaseError, acquire
from app.schemas import UserResponse
from app.security import ExpiredTokenError, InvalidTokenError, decode_access_token

logger = logging.getLogger(__name__)

#: OpenAPI security scheme. `auto_error=False` lets this module answer every
#: credential problem itself, so all of them produce the same 401 shape.
bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token")

#: Details of the 401 answers. They describe the *credential*, never the
#: account, so a caller cannot learn whether a user exists.
MISSING_CREDENTIALS_DETAIL = "missing bearer credentials"
INVALID_TOKEN_DETAIL = "invalid access token"
EXPIRED_TOKEN_DETAIL = "access token has expired"
UNKNOWN_USER_DETAIL = "authenticated user does not exist"
DATABASE_UNAVAILABLE_DETAIL = "user store is unavailable"


@dataclass(frozen=True)
class UserRecord:
    """A row of the ``users`` table."""

    id: int
    username: str
    password_hash: str
    created_at: datetime


def unauthorized(detail: str) -> HTTPException:
    """Return a 401 error carrying the RFC 6750 challenge header."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def database_unavailable(exc: BaseException) -> HTTPException:
    """Return a 503 error. The cause is logged, never handed to the client."""
    logger.error("database unavailable: %s", type(exc).__name__)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=DATABASE_UNAVAILABLE_DETAIL,
    )


async def fetch_user_by_id(user_id: int) -> UserRecord | None:
    """Return the user with *user_id*, or ``None`` when there is no such row."""
    try:
        async with acquire() as connection:
            row = await connection.fetchrow(
                "SELECT id, username, password_hash, created_at FROM users WHERE id = $1",
                user_id,
            )
    except DatabaseError as exc:
        raise database_unavailable(exc) from exc
    except (asyncpg.PostgresError, OSError) as exc:
        raise database_unavailable(exc) from exc
    if row is None:
        return None
    return UserRecord(
        id=row["id"],
        username=row["username"],
        password_hash=row["password_hash"],
        created_at=row["created_at"],
    )


async def fetch_user_by_username(username: str) -> UserRecord | None:
    """Return the user named *username*, or ``None`` when there is no such row."""
    try:
        async with acquire() as connection:
            row = await connection.fetchrow(
                "SELECT id, username, password_hash, created_at FROM users WHERE username = $1",
                username,
            )
    except DatabaseError as exc:
        raise database_unavailable(exc) from exc
    except (asyncpg.PostgresError, OSError) as exc:
        raise database_unavailable(exc) from exc
    if row is None:
        return None
    return UserRecord(
        id=row["id"],
        username=row["username"],
        password_hash=row["password_hash"],
        created_at=row["created_at"],
    )


async def authenticate_request(
    request: Request,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Security(bearer_scheme)
    ],
) -> UserResponse:
    """Authenticate the request and return the user it belongs to.

    Raises a 401 for a missing, malformed, badly signed or expired token and
    for a token whose user no longer exists; a 503 when the user store cannot
    be reached.
    """
    if credentials is None:
        raise unauthorized(MISSING_CREDENTIALS_DETAIL)
    try:
        payload = decode_access_token(credentials.credentials)
    except ExpiredTokenError as exc:
        raise unauthorized(EXPIRED_TOKEN_DETAIL) from exc
    except InvalidTokenError as exc:
        raise unauthorized(INVALID_TOKEN_DETAIL) from exc

    subject = payload.get("sub")
    try:
        user_id = int(str(subject))
    except (TypeError, ValueError) as exc:
        raise unauthorized(INVALID_TOKEN_DETAIL) from exc

    record = await fetch_user_by_id(user_id)
    if record is None:
        raise unauthorized(UNKNOWN_USER_DETAIL)

    user = UserResponse(id=record.id, username=record.username, created_at=record.created_at)
    request.state.user = user
    return user


async def get_current_user(
    user: Annotated[UserResponse, Depends(authenticate_request)],
) -> UserResponse:
    """Dependency every protected endpoint declares."""
    return user
