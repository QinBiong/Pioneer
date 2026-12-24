"""Shared pytest fixtures.

Database-backed tests never touch ``public``: a throwaway ``test_<uuid>`` schema
is created inside the target database, ``DB_SCHEMA`` is pointed at it, migrations
are applied there, and the schema is dropped (CASCADE) at the end of the session.

If PostgreSQL is unreachable, the target database is missing, or the role lacks
CREATE on schemas, the affected tests are skipped with an explicit reason that is
also repeated in the terminal summary — they never pass silently. No ``.env`` file
is written and no credential is printed.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import asyncpg  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.config import Settings, get_settings  # noqa: E402
from app.db import (  # noqa: E402
    DatabaseError,
    apply_migrations,
    mask_dsn,
    normalize_dsn,
    safe_error_text,
)
from app.main import create_app  # noqa: E402
from app.security import hash_password  # noqa: E402

#: Reason text when the database layer is unavailable; reported in the summary.
_db_unavailable: str | None = None

_SCHEMA_RE = re.compile(r"^test_[0-9a-f]{32}$")

#: Password used for users created by the ``make_user`` fixture.
TEST_PASSWORD = "test-only-password"


@pytest.fixture
def anyio_backend() -> str:
    """Run async tests and fixtures on asyncio."""
    return "asyncio"


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:
    """Make a database blockage impossible to miss."""
    if _db_unavailable is not None:
        terminalreporter.write_sep("=", "DATABASE-BACKED TESTS SKIPPED")
        for line in _db_unavailable.splitlines():
            terminalreporter.write_line(line)


def _resolve_dsn() -> str:
    """Return the normalized DSN from the environment or the repo ``.env``."""
    try:
        settings = Settings(_env_file=REPO_ROOT / ".env")
    except ValidationError as exc:
        raise DatabaseError(
            f"DATABASE_URL is not configured in the environment or in "
            f"{REPO_ROOT / '.env'} ({exc.error_count()} validation error(s))"
        ) from exc
    return normalize_dsn(settings.database_url)


def _failure_reason(url: str, exc: BaseException) -> str:
    return (
        f"{type(exc).__name__}: {safe_error_text(str(exc), url)}\n"
        f"target: {mask_dsn(url)}\n"
        "Database-backed tests were skipped; unit tests are unaffected. Start "
        "PostgreSQL and run 'python3 scripts/init_db.py' to enable them."
    )


async def _create_schema(url: str, schema: str) -> None:
    """Create *schema* and apply migrations inside it."""
    conn = await asyncpg.connect(url, server_settings={"search_path": schema})
    try:
        await conn.execute(f'CREATE SCHEMA "{schema}"')
        await apply_migrations(conn)
    finally:
        await conn.close()


async def _drop_schema(url: str, schema: str) -> None:
    conn = await asyncpg.connect(url)
    try:
        await conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
    finally:
        await conn.close()


@pytest.fixture(scope="session")
def db_schema() -> Iterator[str]:
    """Create an isolated test schema and point ``DB_SCHEMA`` at it."""
    global _db_unavailable
    try:
        url = _resolve_dsn()
    except DatabaseError as exc:
        _db_unavailable = str(exc)
        pytest.skip(_db_unavailable)

    schema = f"test_{uuid.uuid4().hex}"
    assert _SCHEMA_RE.match(schema)
    try:
        asyncio.run(_create_schema(url, schema))
    except (asyncpg.PostgresError, OSError, DatabaseError) as exc:
        _db_unavailable = _failure_reason(url, exc)
        pytest.skip(_db_unavailable)

    previous = os.environ.get("DB_SCHEMA")
    os.environ["DB_SCHEMA"] = schema
    get_settings.cache_clear()
    try:
        yield schema
    finally:
        if previous is None:
            os.environ.pop("DB_SCHEMA", None)
        else:
            os.environ["DB_SCHEMA"] = previous
        get_settings.cache_clear()
        try:
            asyncio.run(_drop_schema(url, schema))
        except (asyncpg.PostgresError, OSError) as exc:  # pragma: no cover - cleanup
            print(
                f"WARNING: could not drop test schema {schema}: "
                f"{type(exc).__name__}: {safe_error_text(str(exc), url)}",
                file=sys.stderr,
            )


@pytest.fixture
def client(db_schema: str) -> Iterator[TestClient]:
    """A TestClient whose app lifespan owns a pool bound to the test schema."""
    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture
async def db_conn(db_schema: str) -> AsyncIterator[asyncpg.Connection]:
    """A direct connection whose search_path is the test schema."""
    settings = get_settings()
    conn = await asyncpg.connect(
        normalize_dsn(settings.database_url),
        server_settings={"search_path": settings.db_schema},
    )
    try:
        yield conn
    finally:
        await conn.close()


MakeUser = Callable[..., Awaitable[dict]]


@pytest.fixture
async def make_user(db_conn: asyncpg.Connection) -> MakeUser:
    """Factory inserting a user row directly (no HTTP layer) into the test schema."""

    async def _make_user(
        username: str | None = None, password: str = TEST_PASSWORD
    ) -> dict:
        name = username or f"user_{uuid.uuid4().hex[:12]}"
        row = await db_conn.fetchrow(
            "INSERT INTO users (username, password_hash) VALUES ($1, $2) "
            "RETURNING id, username, created_at",
            name,
            hash_password(password),
        )
        return {
            "id": row["id"],
            "username": row["username"],
            "password": password,
            "created_at": row["created_at"],
        }

    return _make_user
