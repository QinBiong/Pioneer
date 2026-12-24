"""Tests for login, JWT authentication and the protected endpoint.

Every database-backed case runs inside the throwaway ``test_<uuid>`` schema
created by ``tests/conftest.py``; ``public`` is never written to. Users are
inserted directly with the ``make_user`` fixture (which hashes the password
with ``app.security.hash_password``) because the registration endpoint is
developed in parallel and is not available on this branch.

No credential, password hash or signing key is printed by this module.
"""

from __future__ import annotations

import time
import uuid

import jwt
import pytest

from app.api.login import INVALID_CREDENTIALS_DETAIL
from app.config import get_settings
from app.security import create_access_token, decode_access_token

pytestmark = pytest.mark.anyio

PASSWORD = "correct-horse-battery-staple"
OTHER_SECRET = "a-completely-different-signing-secret-0123456789"


@pytest.fixture
def username() -> str:
    """A user name unique per test: the test schema lives for the whole session."""
    return f"auth_user_{uuid.uuid4().hex[:12]}"


def _login(client, username: str, password: str = PASSWORD):
    """POST /auth/login and return the response."""
    return client.post(
        "/auth/login", json={"username": username, "password": password}
    )


def _auth(token: str) -> dict[str, str]:
    """Return the Authorization header for *token*."""
    return {"Authorization": f"Bearer {token}"}


# --- login ----------------------------------------------------------------


async def test_login_returns_a_parsable_token(client, make_user, username: str) -> None:
    user = await make_user(username=username, password=PASSWORD)

    response = _login(client, username)

    assert response.status_code == 200
    body = response.json()
    settings = get_settings()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.jwt_expire_seconds

    payload = decode_access_token(body["access_token"])
    assert payload["sub"] == str(user["id"])
    assert payload["exp"] - payload["iat"] == settings.jwt_expire_seconds
    assert payload["exp"] > time.time()


async def test_login_rejects_a_wrong_password(client, make_user, username: str) -> None:
    await make_user(username=username, password=PASSWORD)

    response = _login(client, username, password="not-the-password")

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_CREDENTIALS_DETAIL


async def test_login_rejects_an_unknown_user(client) -> None:
    response = _login(client, "nobody-with-this-name")

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_CREDENTIALS_DETAIL


async def test_login_failures_are_indistinguishable(
    client, make_user, username: str
) -> None:
    """Unknown user and wrong password must not allow user enumeration."""
    await make_user(username=username, password=PASSWORD)

    wrong_password = _login(client, username, password="not-the-password")
    unknown_user = _login(client, "nobody-with-this-name")

    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()


async def test_login_never_echoes_the_credentials(client, make_user, username: str) -> None:
    await make_user(username=username, password=PASSWORD)

    response = _login(client, username)

    raw = response.text
    assert PASSWORD not in raw
    assert "password_hash" not in raw
    assert "scrypt$" not in raw


async def test_login_validates_the_request_body(client) -> None:
    response = client.post("/auth/login", json={"username": "", "password": ""})

    assert response.status_code == 422


# --- protected endpoint ---------------------------------------------------


async def test_protected_endpoint_returns_the_current_user(
    client, make_user, username: str
) -> None:
    user = await make_user(username=username, password=PASSWORD)
    token = _login(client, username).json()["access_token"]

    response = client.get("/me", headers=_auth(token))

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == user["id"]
    assert body["username"] == user["username"]
    assert body["created_at"]
    assert "password_hash" not in body


async def test_protected_endpoint_requires_credentials(client) -> None:
    response = client.get("/me")

    assert response.status_code == 401
    assert response.headers.get("WWW-Authenticate") == "Bearer"


@pytest.mark.parametrize(
    "header",
    [
        "Bearer",
        "Bearer ",
        "Basic dXNlcjpwYXNz",
        "Token abc.def.ghi",
        "abc",
        "Bearer not.a.jwt",
    ],
)
async def test_protected_endpoint_rejects_malformed_headers(client, header: str) -> None:
    response = client.get("/me", headers={"Authorization": header})

    assert response.status_code == 401


async def test_protected_endpoint_rejects_a_token_signed_with_another_secret(
    client, make_user, username: str
) -> None:
    user = await make_user(username=username, password=PASSWORD)
    forged = jwt.encode(
        {"sub": str(user["id"]), "exp": int(time.time()) + 60},
        OTHER_SECRET,
        algorithm="HS256",
    )

    response = client.get("/me", headers=_auth(forged))

    assert response.status_code == 401


async def test_protected_endpoint_rejects_an_expired_token(
    client, make_user, username: str
) -> None:
    user = await make_user(username=username, password=PASSWORD)
    expired = create_access_token(user["id"], expires_seconds=-1)

    response = client.get("/me", headers=_auth(expired))

    assert response.status_code == 401


async def test_protected_endpoint_rejects_a_token_of_a_deleted_user(
    client, make_user, db_conn, username: str
) -> None:
    user = await make_user(username=username, password=PASSWORD)
    token = create_access_token(user["id"])
    await db_conn.execute("DELETE FROM users WHERE id = $1", user["id"])

    response = client.get("/me", headers=_auth(token))

    assert response.status_code == 401


async def test_protected_endpoint_rejects_a_token_of_an_unknown_user(client) -> None:
    token = create_access_token(987654321)

    response = client.get("/me", headers=_auth(token))

    assert response.status_code == 401


async def test_protected_endpoint_rejects_a_token_without_a_usable_subject(client) -> None:
    settings = get_settings()
    token = jwt.encode(
        {"sub": "not-a-number", "exp": int(time.time()) + 60},
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )

    response = client.get("/me", headers=_auth(token))

    assert response.status_code == 401


# --- isolation ------------------------------------------------------------


async def test_auth_flow_does_not_touch_the_public_schema(
    client, make_user, db_conn, username: str
) -> None:
    await make_user(username=username, password=PASSWORD)
    token = _login(client, username).json()["access_token"]
    assert client.get("/me", headers=_auth(token)).status_code == 200

    if await db_conn.fetchval("SELECT to_regclass('public.users')") is not None:
        leaked = await db_conn.fetchval(
            "SELECT count(*) FROM public.users WHERE username = $1", username
        )
        assert leaked == 0
