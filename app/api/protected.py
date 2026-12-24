"""Token-protected endpoint: ``GET /me``.

Every route in this module depends on ``app.deps.get_current_user``, which
performs the bearer-token and JWT validation; there is no way to add a route
here without the authentication check.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from app.deps import get_current_user
from app.schemas import UserResponse

router = APIRouter(tags=["protected"])


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Return the profile of the authenticated user",
    responses={401: {"description": "Missing, invalid or expired access token"}},
)
async def read_current_user(
    current_user: Annotated[UserResponse, Depends(get_current_user)],
) -> UserResponse:
    """Return the profile of the authenticated user."""
    return current_user
