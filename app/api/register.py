"""Registration endpoint: ``POST /auth/register``."""

from __future__ import annotations

import logging

import asyncpg
from fastapi import APIRouter, HTTPException, status

from app.config import get_settings
from app.db import DatabaseError, acquire, safe_error_text
from app.schemas import RegisterRequest, UserResponse
from app.security import hash_password

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

INSERT_USER_SQL = """
INSERT INTO users (username, password_hash)
VALUES ($1, $2)
RETURNING id, username, created_at
"""

#: Generic detail for server-side failures: never echo driver messages, which
#: could carry connection details.
DATABASE_UNAVAILABLE_DETAIL = "database unavailable"
USERNAME_TAKEN_DETAIL = "username already exists"


def _safe_log_detail(exc: BaseException) -> str:
    """Return a log-safe description of *exc*: no password, no DSN."""
    try:
        settings = get_settings()
    except Exception:  # pragma: no cover - configuration is validated at startup
        return type(exc).__name__
    return safe_error_text(str(exc), settings.database_url)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
async def register(payload: RegisterRequest) -> UserResponse:
    """Create a user account, storing only a salted hash of the password.

    Request validation (username length, password length) is handled by
    :class:`~app.schemas.RegisterRequest` and reported as 422. A username clash
    is reported as 409, relying on the ``users_username_key`` unique constraint
    so concurrent registrations cannot both succeed.
    """
    password_hash = hash_password(payload.password)
    try:
        async with acquire() as connection:
            row = await connection.fetchrow(
                INSERT_USER_SQL, payload.username, password_hash
            )
    except asyncpg.UniqueViolationError:
        # Either a plain duplicate or a lost race with a concurrent registration.
        logger.info("registration rejected, username taken: %s", payload.username)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=USERNAME_TAKEN_DETAIL
        ) from None
    except (DatabaseError, asyncpg.PostgresError, OSError) as exc:
        logger.error(
            "registration failed for username=%s: %s: %s",
            payload.username,
            type(exc).__name__,
            _safe_log_detail(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=DATABASE_UNAVAILABLE_DETAIL,
        ) from exc

    logger.info("registered user id=%s username=%s", row["id"], row["username"])
    return UserResponse(
        id=row["id"], username=row["username"], created_at=row["created_at"]
    )
