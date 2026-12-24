"""Request/response models shared by the auth API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 50
PASSWORD_MIN_LENGTH = 8


class RegisterRequest(BaseModel):
    """Credentials submitted by ``POST /register``."""

    username: str = Field(
        min_length=USERNAME_MIN_LENGTH,
        max_length=USERNAME_MAX_LENGTH,
        description=f"{USERNAME_MIN_LENGTH}..{USERNAME_MAX_LENGTH} characters",
    )
    password: str = Field(
        min_length=PASSWORD_MIN_LENGTH,
        description=f"at least {PASSWORD_MIN_LENGTH} characters",
    )


class LoginRequest(BaseModel):
    """Credentials submitted by ``POST /login``.

    Deliberately permissive: rejecting short or unknown values here would leak
    which accounts exist. Validation lives in :class:`RegisterRequest`.
    """

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class UserResponse(BaseModel):
    """A user row as exposed to clients (never includes the password hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    created_at: datetime


class TokenResponse(BaseModel):
    """Successful authentication result."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="token lifetime in seconds")
