"""Tests for scripts/init_db.py driven by a fake asyncpg server.

They cover the create-if-missing/idempotency logic and every failure path
(connection refused, bad login, missing CREATEDB privilege, unreachable target
database, failing migration), asserting that no message ever leaks the password.
Real-database behaviour lives in tests/test_db_integration.py.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest

from app.db import database_name
from scripts.init_db import (
    ConfigurationError,
    ConnectionFailure,
    MigrationFailure,
    PrivilegeError,
    init_database,
    main,
)

FAKE_DSN = "postgresql+asyncpg://unit_user:unit-test-password@127.0.0.1:5432/pioneer"
FAKE_PASSWORD = "unit-test-password"
TARGET_DB = "pioneer"
MAINTENANCE_DB = "postgres"


class FakeConnection:
    """Minimal asyncpg connection: records statements, emulates CREATE DATABASE."""

    def __init__(self, database: str, server: FakePostgres, kwargs: dict) -> None:
        self.database = database
        self.server = server
        self.connect_kwargs = kwargs
        self.statements: list[tuple[str, tuple]] = []
        self.closed = False

    async def fetchval(self, query: str, *args: object) -> object:
        self.statements.append((query, args))
        if query.startswith("SELECT 1 FROM pg_database"):
            return 1 if args[0] in self.server.databases else None
        raise AssertionError(f"unexpected fetchval query: {query}")

    async def execute(self, sql: str, *args: object) -> None:
        self.statements.append((sql, args))
        created = re.fullmatch(r'CREATE DATABASE "(?P<name>[^"]+)"', sql.strip())
        if created is None and self.server.migration_error is not None:
            raise self.server.migration_error
        if created is not None:
            self.server.create_database(created["name"])

    async def close(self) -> None:
        self.closed = True


class FakePostgres:
    """Stand-in for a PostgreSQL instance, installed as ``asyncpg.connect``."""

    def __init__(
        self,
        *,
        databases: tuple[str, ...] = (MAINTENANCE_DB,),
        connect_error: Exception | None = None,
        target_error: Exception | None = None,
        create_error: Exception | None = None,
        migration_error: Exception | None = None,
    ) -> None:
        self.databases: set[str] = set(databases)
        self.connect_error = connect_error
        self.target_error = target_error
        self.create_error = create_error
        self.migration_error = migration_error
        self.connections: list[FakeConnection] = []

    def create_database(self, name: str) -> None:
        if self.create_error is not None:
            raise self.create_error
        self.databases.add(name)

    async def connect(self, dsn: str, **kwargs: object) -> FakeConnection:
        if self.connect_error is not None:
            raise self.connect_error
        database = kwargs.get("database") or database_name(dsn)
        if database != MAINTENANCE_DB and self.target_error is not None:
            raise self.target_error
        if database not in self.databases:
            raise asyncpg.InvalidCatalogNameError(f'database "{database}" does not exist')
        connection = FakeConnection(database, self, dict(kwargs))
        self.connections.append(connection)
        return connection

    @property
    def statements(self) -> list[str]:
        return [sql for connection in self.connections for sql, _ in connection.statements]

    @property
    def all_closed(self) -> bool:
        return all(connection.closed for connection in self.connections)


@pytest.fixture(autouse=True)
def fake_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep init_db away from the real .env values and the real server."""
    monkeypatch.setenv("DATABASE_URL", FAKE_DSN)
    monkeypatch.delenv("DB_SCHEMA", raising=False)
    yield


def install(monkeypatch: pytest.MonkeyPatch, server: FakePostgres) -> FakePostgres:
    """Route every ``asyncpg.connect`` call in init_db to *server*."""
    monkeypatch.setattr(asyncpg, "connect", server.connect)
    return server


def healthy(monkeypatch: pytest.MonkeyPatch) -> FakePostgres:
    """A server that already has the maintenance and target databases."""
    return install(monkeypatch, FakePostgres(databases=(MAINTENANCE_DB, TARGET_DB)))


@pytest.mark.anyio
async def test_creates_missing_database_and_applies_migrations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = install(monkeypatch, FakePostgres())

    result = await init_database(FAKE_DSN)

    assert result.database == TARGET_DB
    assert result.schema == "public"
    assert result.database_created is True
    assert result.migrations == ("001_init.sql",)
    assert 'CREATE DATABASE "pioneer"' in fake.statements
    assert any("CREATE TABLE IF NOT EXISTS users" in sql for sql in fake.statements)
    assert fake.all_closed


@pytest.mark.anyio
async def test_skips_existing_database(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = healthy(monkeypatch)

    result = await init_database(FAKE_DSN)

    assert result.database_created is False
    assert result.migrations == ("001_init.sql",)
    assert not any(sql.startswith("CREATE DATABASE") for sql in fake.statements)


@pytest.mark.anyio
async def test_running_twice_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = install(monkeypatch, FakePostgres())

    first = await init_database(FAKE_DSN)
    second = await init_database(FAKE_DSN)

    assert first.database_created is True
    assert second.database_created is False
    assert second.migrations == first.migrations
    assert sum(sql.startswith("CREATE DATABASE") for sql in fake.statements) == 1


@pytest.mark.anyio
async def test_schema_override_is_used_as_search_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = healthy(monkeypatch)

    result = await init_database(FAKE_DSN, schema="auth")

    assert result.schema == "auth"
    target = [c for c in fake.connections if c.database == TARGET_DB][0]
    assert target.connect_kwargs["server_settings"] == {"search_path": "auth"}


@pytest.mark.anyio
async def test_missing_privilege_reports_required_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install(
        monkeypatch,
        FakePostgres(
            create_error=asyncpg.InsufficientPrivilegeError(
                "permission denied to create database"
            )
        ),
    )

    with pytest.raises(PrivilegeError) as excinfo:
        await init_database(FAKE_DSN)

    message = str(excinfo.value)
    assert "ALTER ROLE unit_user CREATEDB" in message
    assert "permission denied to create database" in message
    assert FAKE_PASSWORD not in message


@pytest.mark.anyio
async def test_unreachable_server_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch, FakePostgres(connect_error=OSError("Connection refused")))

    with pytest.raises(ConnectionFailure) as excinfo:
        await init_database(FAKE_DSN)

    message = str(excinfo.value)
    assert "Connection refused" in message
    assert "unit_user:***@" in message
    assert FAKE_PASSWORD not in message


@pytest.mark.anyio
async def test_bad_login_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    install(
        monkeypatch,
        FakePostgres(
            connect_error=asyncpg.InvalidPasswordError(
                'password authentication failed for user "unit_user"'
            )
        ),
    )

    with pytest.raises(ConnectionFailure) as excinfo:
        await init_database(FAKE_DSN)

    message = str(excinfo.value)
    assert "password authentication failed" in message
    assert FAKE_PASSWORD not in message


@pytest.mark.anyio
async def test_denied_target_database_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    install(
        monkeypatch,
        FakePostgres(
            databases=(MAINTENANCE_DB, TARGET_DB),
            target_error=asyncpg.InsufficientPrivilegeError(
                f'permission denied for database "{TARGET_DB}"'
            ),
        ),
    )

    with pytest.raises(ConnectionFailure) as excinfo:
        await init_database(FAKE_DSN)

    assert "permission denied for database" in str(excinfo.value)


@pytest.mark.anyio
async def test_failing_migration_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    install(
        monkeypatch,
        FakePostgres(
            databases=(MAINTENANCE_DB, TARGET_DB),
            migration_error=asyncpg.UndefinedTableError("relation does not exist"),
        ),
    )

    with pytest.raises(MigrationFailure) as excinfo:
        await init_database(FAKE_DSN)

    assert "001_init.sql" in str(excinfo.value)


@pytest.mark.anyio
async def test_unsupported_scheme_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match="postgresql://"):
        await init_database("mysql://unit_user:p@127.0.0.1:5432/pioneer")


@pytest.mark.anyio
async def test_unsafe_database_name_is_rejected() -> None:
    with pytest.raises(ConfigurationError, match="identifier"):
        await init_database('postgresql://unit_user:p@127.0.0.1:5432/pio"neer')


@pytest.mark.anyio
async def test_unsafe_schema_name_is_rejected() -> None:
    with pytest.raises(ConfigurationError, match="identifier"):
        await init_database(FAKE_DSN, schema="public; DROP TABLE users")


@pytest.mark.anyio
async def test_missing_database_url_is_a_configuration_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr("scripts.init_db.REPO_ROOT", tmp_path)

    with pytest.raises(ConfigurationError, match="DATABASE_URL is not configured"):
        await init_database()


def test_cli_prints_summary_without_credentials(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    install(monkeypatch, FakePostgres())

    assert main([]) == 0

    out = capsys.readouterr().out
    assert "database 'pioneer' created" in out
    assert "001_init.sql" in out
    assert "schema: public" in out
    assert "unit_user:***@" in out
    assert FAKE_PASSWORD not in out


def test_cli_exit_code_for_missing_privilege(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    install(
        monkeypatch,
        FakePostgres(
            create_error=asyncpg.InsufficientPrivilegeError(
                "permission denied to create database"
            )
        ),
    )

    assert main([]) == 4

    captured = capsys.readouterr()
    assert "ALTER ROLE unit_user CREATEDB" in captured.err
    assert FAKE_PASSWORD not in captured.err + captured.out


def test_cli_exit_code_for_connection_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    install(monkeypatch, FakePostgres(connect_error=OSError("Connection refused")))

    assert main([]) == 3
    assert FAKE_PASSWORD not in capsys.readouterr().err


def test_cli_exit_code_for_missing_configuration(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr("scripts.init_db.REPO_ROOT", tmp_path)

    assert main([]) == 2
    assert "DATABASE_URL is not configured" in capsys.readouterr().err


def test_cli_accepts_overrides(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = healthy(monkeypatch)

    assert main(["--database-url", FAKE_DSN, "--schema", "auth"]) == 0

    out = capsys.readouterr().out
    assert "schema: auth" in out
    assert "already exists" in out
    assert any(
        connection.connect_kwargs.get("server_settings") == {"search_path": "auth"}
        for connection in fake.connections
    )
