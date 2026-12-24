"""Integration tests against a real PostgreSQL server.

Every test here runs inside the throwaway ``test_<uuid>`` schema created by
``tests/conftest.py``; ``public`` is never written to. If the server is down, the
target database does not exist or the role lacks privileges, the tests are skipped
with an explicit reason (repeated in the terminal summary) instead of passing.
"""

from __future__ import annotations

import asyncpg
import pytest

from app.db import apply_migrations, close_pool, get_pool, init_pool
from app.security import verify_password
from scripts.init_db import init_database

pytestmark = pytest.mark.anyio


def test_health_endpoint(client) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_migrations_are_idempotent(db_conn: asyncpg.Connection, db_schema: str) -> None:
    first = await apply_migrations(db_conn)
    second = await apply_migrations(db_conn)

    assert first == second == ["001_init.sql"]
    columns = await db_conn.fetch(
        "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
        "WHERE table_schema = $1 AND table_name = 'users' ORDER BY ordinal_position",
        db_schema,
    )
    assert [(row["column_name"], row["data_type"]) for row in columns] == [
        ("id", "bigint"),
        ("username", "text"),
        ("password_hash", "text"),
        ("created_at", "timestamp with time zone"),
    ]
    assert [row["is_nullable"] for row in columns] == ["NO", "NO", "NO", "NO"]


async def test_search_path_resolves_to_the_test_schema(
    db_conn: asyncpg.Connection, db_schema: str
) -> None:
    assert await db_conn.fetchval("SELECT current_schema()") == db_schema
    assert await db_conn.fetchval(
        "SELECT n.nspname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.oid = to_regclass('users')"
    ) == db_schema


async def test_pool_connections_use_the_test_schema(db_schema: str) -> None:
    await init_pool()
    try:
        async with get_pool().acquire() as connection:
            assert await connection.fetchval("SELECT current_schema()") == db_schema
    finally:
        await close_pool()


async def test_make_user_stores_a_hash_and_enforces_unique_usernames(
    db_conn: asyncpg.Connection, make_user
) -> None:
    user = await make_user(username="alice_example", password="long-enough-password")

    row = await db_conn.fetchrow(
        "SELECT username, password_hash, created_at FROM users WHERE id = $1", user["id"]
    )
    assert row["username"] == "alice_example"
    assert row["password_hash"].startswith("scrypt$")
    assert "long-enough-password" not in row["password_hash"]
    assert verify_password("long-enough-password", row["password_hash"]) is True
    assert verify_password("wrong-password", row["password_hash"]) is False
    assert row["created_at"] is not None

    with pytest.raises(asyncpg.UniqueViolationError):
        await make_user(username="alice_example")


async def test_test_data_does_not_leak_into_public(
    db_conn: asyncpg.Connection, make_user
) -> None:
    user = await make_user()

    assert await db_conn.fetchval("SELECT count(*) FROM users WHERE id = $1", user["id"]) == 1
    if await db_conn.fetchval("SELECT to_regclass('public.users')") is not None:
        leaked = await db_conn.fetchval(
            "SELECT count(*) FROM public.users WHERE username = $1", user["username"]
        )
        assert leaked == 0


async def test_init_database_is_idempotent_on_the_real_server(db_schema: str) -> None:
    """Safe here: the database already exists, so no CREATE DATABASE is issued."""
    first = await init_database()
    second = await init_database()

    assert first.database_created is False
    assert second.database_created is False
    assert first.schema == second.schema == db_schema
    assert first.migrations == ("001_init.sql",)
