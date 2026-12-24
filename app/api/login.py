"""Login endpoint: ``POST /auth/login``.

Exchanges a username and a password for a signed access token. Unknown users
and wrong passwords produce the very same 401 answer so the endpoint cannot be
used to enumerate accounts.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, status

from app.config import get_settings
from app.deps import fetch_user_by_username
from app.schemas import LoginRequest, TokenResponse
from app.security import (
    InvalidPasswordHashError,
    create_access_token,
    hash_password,
    verify_password,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

#: Identical for "unknown user" and "wrong password": no user enumeration.
INVALID_CREDENTIALS_DETAIL = "incorrect username or password"

#: Cached hash used when the user does not exist, so that the failure path
#: costs the same as the password check of an existing account.
_dummy_hash: str | None = None


def _timing_equaliser_hash() -> str:
    """Return (and cache) a throwaway hash for the unknown-user path."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("unknown-user-timing-equaliser")
    return _dummy_hash


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Log in with a username and a password",
    responses={
        401: {"description": "Unknown user or wrong password"},
        503: {"description": "The user store is unavailable"},
    },
)
async def login(payload: LoginRequest) -> TokenResponse:
    """Authenticate a user and issue an access token."""
    record = await fetch_user_by_username(payload.username)

    stored_hash = (
        record.password_hash if record is not None else _timing_equaliser_hash()
    )
    try:
        password_matches = verify_password(payload.password, stored_hash)
    except InvalidPasswordHashError:
        logger.error("stored password hash of a user is malformed")
        password_matches = False

    if record is None or not password_matches:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS_DETAIL,
        )

    settings = get_settings()
    token = create_access_token(record.id, expires_seconds=settings.jwt_expire_seconds)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.jwt_expire_seconds,
    )
