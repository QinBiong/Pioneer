"""Tests for ``POST /auth/register``.

They run against the isolated ``test_<uuid>`` schema from ``tests/conftest.py``,
so ``public.users`` is never touched. Failure paths are exercised by replacing
``app.api.register.acquire`` instead of breaking the real pool.
"""

from __future__ import annotations

import contextlib
import logging
from datetime import datetime

import asyncpg
import pytest

from app.api.register import DATABASE_UNAVAILABLE_DETAIL, USERNAME_TAKEN_DETAIL
from app.db import DatabaseError, PoolNotInitializedError, safe_error_text
from app.security import verify_password

REGISTER_URL = "/auth/register"
PASSWORD = "long-enough-password"


def register(client, username: str, password: str = PASSWORD):
    return client.post(REGISTER_URL, json={"username": username, "password": password})


class FailingConnection:
    """Connection whose only query raises a canned error."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.queries: list[tuple[str, tuple]] = []

    async def fetchrow(self, query: str, *args: object) -> None:
        self.queries.append((query, args))
        raise self._error


def break_acquire(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> FailingConnection:
    """Make the endpoint's next connection acquisition fail with *error*."""
    connection = FailingConnection(error)

    @contextlib.asynccontextmanager
    async def failing_acquire():
        yield connection

    monkeypatch.setattr("app.api.register.acquire", failing_acquire)
    return connection


# --- happy path -----------------------------------------------------------


def test_register_returns_201_with_public_user_fields(client) -> None:
    response = register(client, "alice_new_account")

    assert response.status_code == 201
    body = response.json()
    assert set(body) == {"id", "username", "created_at"}
    assert body["username"] == "alice_new_account"
    assert isinstance(body["id"], int) and body["id"] > 0
    assert datetime.fromisoformat(body["created_at"]).tzinfo is not None
    assert "password_hash" not in body
    assert PASSWORD not in response.text


@pytest.mark.anyio
async def test_register_stores_scrypt_hash_not_plaintext(client, db_conn) -> None:
    assert register(client, "bob_hashed").status_code == 201

    stored = await db_conn.fetchval(
        "SELECT password_hash FROM users WHERE username = $1", "bob_hashed"
    )
    assert stored is not None
    assert stored.startswith("scrypt$")
    assert PASSWORD not in stored
    assert verify_password(PASSWORD, stored) is True
    assert verify_password("another-password", stored) is False


@pytest.mark.anyio
async def test_identical_passwords_get_different_salts(client, db_conn) -> None:
    assert register(client, "carol_one").status_code == 201
    assert register(client, "carol_two").status_code == 201

    hashes = await db_conn.fetch(
        "SELECT password_hash FROM users WHERE username = ANY($1) ORDER BY username",
        ["carol_one", "carol_two"],
    )
    assert len(hashes) == 2
    assert hashes[0]["password_hash"] != hashes[1]["password_hash"]


def test_boundary_length_inputs_are_accepted(client) -> None:
    assert register(client, "abc").status_code == 201  # 3 chars, minimum
    assert register(client, "d" * 50).status_code == 201  # 50 chars, maximum
    assert register(client, "erin_boundary", "12345678").status_code == 201  # 8 chars


def test_route_is_only_post_auth_register(client) -> None:
    payload = {"username": "frank_route", "password": PASSWORD}
    assert client.post("/register", json=payload).status_code == 404
    assert client.post("/auth/registr", json=payload).status_code == 404
    assert client.get(REGISTER_URL).status_code == 405


# --- duplicate username ---------------------------------------------------


@pytest.mark.anyio
async def test_existing_username_returns_409_without_leaking_details(
    client, make_user
) -> None:
    existing = await make_user(username="gina_taken")

    response = register(client, "gina_taken")

    assert response.status_code == 409
    assert response.json() == {"detail": USERNAME_TAKEN_DETAIL}
    assert "scrypt" not in response.text
    assert existing["password"] not in response.text


@pytest.mark.anyio
async def test_second_http_registration_returns_409_and_inserts_nothing(
    client, db_conn
) -> None:
    assert register(client, "henry_dup").status_code == 201

    assert register(client, "henry_dup").status_code == 409
    assert (
        await db_conn.fetchval("SELECT count(*) FROM users WHERE username = $1", "henry_dup")
        == 1
    )


def test_unique_violation_from_a_race_returns_409(
    client, monkeypatch: pytest.MonkeyPatch
) -> None:
    break_acquire(
        monkeypatch,
        asyncpg.UniqueViolationError(
            'duplicate key value violates unique constraint "users_username_key"'
        ),
    )

    response = register(client, "ivy_race")

    assert response.status_code == 409
    assert response.json() == {"detail": USERNAME_TAKEN_DETAIL}
    assert "users_username_key" not in response.text


# --- validation -----------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"username": "valid_user"},
        {"password": PASSWORD},
        {"username": "ab", "password": PASSWORD},
        {"username": "a" * 51, "password": PASSWORD},
        {"username": "valid_user", "password": "1234567"},
        {"username": "", "password": PASSWORD},
        {"username": "valid_user", "password": ""},
        {"username": None, "password": PASSWORD},
        {"username": "valid_user", "password": None},
        {"username": 12345, "password": PASSWORD},
        {"username": "valid_user", "password": 12345678},
        {"username": ["valid_user"], "password": PASSWORD},
    ],
)
def test_invalid_payload_returns_422(client, payload: dict) -> None:
    response = client.post(REGISTER_URL, json=payload)

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert isinstance(detail, list) and detail
    assert "scrypt" not in response.text


def test_missing_json_body_returns_422(client) -> None:
    assert client.post(REGISTER_URL).status_code == 422


# --- database failure paths ----------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        DatabaseError("pool could not be created"),
        PoolNotInitializedError("database pool is not initialized"),
        asyncpg.ConnectionFailureError("server closed the connection unexpectedly"),
        asyncpg.UndefinedTableError('relation "users" does not exist'),
        OSError("Connection refused"),
    ],
    ids=lambda error: type(error).__name__,
)
def test_database_errors_return_503_with_generic_detail(
    client, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    connection = break_acquire(monkeypatch, error)

    response = register(client, "jack_db_down")

    assert response.status_code == 503
    assert response.json() == {"detail": DATABASE_UNAVAILABLE_DETAIL}
    assert str(error) not in response.text
    assert connection.queries  # the handler really did reach the database layer


def test_database_error_log_hides_credentials(
    client,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    dsn = "postgresql://unit_user:super-secret-password@db-host:5432/pioneer"
    message = safe_error_text(f'cannot connect to "{dsn}"', dsn)

    def broken_acquire():
        raise DatabaseError(message)

    monkeypatch.setattr("app.api.register.acquire", broken_acquire)
    with caplog.at_level(logging.ERROR, logger="app.api.register"):
        response = register(client, "kate_logs")

    assert response.status_code == 503
    assert "super-secret-password" not in caplog.text
    assert "unit_user:***@" in caplog.text
    assert "kate_logs" in caplog.text  # the failure is still diagnosable
    assert PASSWORD not in caplog.text


@pytest.mark.anyio
async def test_registered_user_stays_in_the_isolated_schema(
    client, db_conn, db_schema: str
) -> None:
    assert register(client, "liam_isolated").status_code == 201

    assert await db_conn.fetchval("SELECT current_schema()") == db_schema
    assert (
        await db_conn.fetchval(
            "SELECT count(*) FROM users WHERE username = $1", "liam_isolated"
        )
        == 1
    )
    if await db_conn.fetchval("SELECT to_regclass('public.users')") is not None:
        assert (
            await db_conn.fetchval(
                "SELECT count(*) FROM public.users WHERE username = $1", "liam_isolated"
            )
            == 0
        )


# --- integration with login and the protected endpoint --------------------


@pytest.mark.anyio
async def test_a_registered_user_can_log_in_and_read_the_profile(client) -> None:
    """Register, log in and read the profile: the three endpoints agree."""
    registered = register(client, "nina_roundtrip")
    assert registered.status_code == 201

    login = client.post(
        "/auth/login", json={"username": "nina_roundtrip", "password": PASSWORD}
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    profile = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200
    body = profile.json()
    assert body["id"] == registered.json()["id"]
    assert body["username"] == "nina_roundtrip"
