#!/usr/bin/env python3
"""Create the application database if needed and apply SQL migrations.

Idempotent: existing databases are left alone and the migrations under
``migrations/`` use ``IF NOT EXISTS`` guards, so re-running is safe.

Usage:
    python3 scripts/init_db.py [--database-url DSN] [--schema NAME]
                               [--migrations-dir DIR]

Exit codes: 0 ok, 2 configuration, 3 connection, 4 insufficient privilege,
5 migration failure, 1 any other failure. Credentials are never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import asyncpg  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.config import Settings  # noqa: E402
from app.db import (  # noqa: E402
    MIGRATIONS_DIR,
    DatabaseError,
    MigrationError,
    apply_migrations,
    database_name,
    mask_dsn,
    normalize_dsn,
    safe_error_text,
)

#: Maintenance database used to run CREATE DATABASE.
MAINTENANCE_DATABASE = "postgres"

#: Conservative identifier check: the name is interpolated into DDL, so anything
#: outside this set is rejected instead of quoted.
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


class InitDbError(RuntimeError):
    """Base class for init_db failures; ``exit_code`` is the CLI status."""

    exit_code = 1


class ConfigurationError(InitDbError):
    """DATABASE_URL is missing, malformed or points at an unusable name."""

    exit_code = 2


class ConnectionFailure(InitDbError):
    """PostgreSQL could not be reached or refused the login."""

    exit_code = 3


class PrivilegeError(InitDbError):
    """The configured role lacks the privilege the step needs."""

    exit_code = 4


class MigrationFailure(InitDbError):
    """A migration file failed to execute."""

    exit_code = 5


@dataclass(frozen=True)
class InitDatabaseResult:
    """Outcome of a successful :func:`init_database` run."""

    database: str
    schema: str
    database_created: bool
    migrations: tuple[str, ...]
    #: DSN with the password masked, safe to log.
    masked_dsn: str


def _role_of(url: str) -> str:
    return urllib.parse.urlsplit(normalize_dsn(url)).username or "<unknown role>"


def _resolve(database_url: str | None, schema: str | None) -> tuple[str, str, str]:
    """Return ``(dsn, schema, database)`` from arguments or the environment."""
    url = database_url
    target_schema = schema
    if url is None or target_schema is None:
        try:
            settings = Settings(_env_file=REPO_ROOT / ".env")
        except ValidationError as exc:
            raise ConfigurationError(
                "DATABASE_URL is not configured. Set it in the environment or in "
                f"{REPO_ROOT / '.env'}: {exc.error_count()} validation error(s)"
            ) from exc
        url = settings.database_url if url is None else url
        target_schema = settings.db_schema if target_schema is None else target_schema
    try:
        database = database_name(url)
    except DatabaseError as exc:
        raise ConfigurationError(str(exc)) from exc
    if not _SAFE_IDENTIFIER_RE.match(database):
        raise ConfigurationError(
            f"database name {database!r} is not a plain SQL identifier; refusing to "
            "interpolate it into CREATE DATABASE"
        )
    if not _SAFE_IDENTIFIER_RE.match(target_schema):
        raise ConfigurationError(f"schema name {target_schema!r} is not a plain SQL identifier")
    return normalize_dsn(url), target_schema, database


async def ensure_database(url: str, database: str) -> bool:
    """Create *database* when it does not exist yet. Returns True if created."""
    try:
        conn = await asyncpg.connect(url, database=MAINTENANCE_DATABASE)
    except (asyncpg.PostgresError, OSError, ValueError) as exc:
        raise ConnectionFailure(
            f"cannot connect to maintenance database {MAINTENANCE_DATABASE!r} "
            f"({mask_dsn(url)}): {type(exc).__name__}: {safe_error_text(str(exc), url)}"
        ) from exc
    try:
        if await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", database):
            return False
        try:
            await conn.execute(f'CREATE DATABASE "{database}"')
        except asyncpg.DuplicateObjectError:
            # Another process created it between the check and the statement.
            return False
        except asyncpg.InsufficientPrivilegeError as exc:
            role = _role_of(url)
            raise PrivilegeError(
                f"role {role!r} is not allowed to create database {database!r} ({exc}). "
                f"A PostgreSQL superuser must grant it once: ALTER ROLE {role} CREATEDB; "
                f'or create the database directly: CREATE DATABASE "{database}" OWNER {role};'
            ) from exc
        except asyncpg.PostgresError as exc:
            raise InitDbError(
                f'CREATE DATABASE "{database}" failed: {type(exc).__name__}: '
                f"{safe_error_text(str(exc), url)}"
            ) from exc
        return True
    finally:
        await conn.close()


async def init_database(
    database_url: str | None = None,
    *,
    schema: str | None = None,
    migrations_dir: Path | str | None = None,
) -> InitDatabaseResult:
    """Create the target database if missing, then apply all migrations to it."""
    url, target_schema, database = _resolve(database_url, schema)
    created = await ensure_database(url, database)
    try:
        conn = await asyncpg.connect(
            url, server_settings={"search_path": target_schema}
        )
    except (asyncpg.PostgresError, OSError, ValueError) as exc:
        raise ConnectionFailure(
            f"cannot connect to database {database!r} ({mask_dsn(url)}): "
            f"{type(exc).__name__}: {safe_error_text(str(exc), url)}"
        ) from exc
    try:
        applied = await apply_migrations(conn, migrations_dir or MIGRATIONS_DIR)
    except MigrationError as exc:
        raise MigrationFailure(str(exc)) from exc
    finally:
        await conn.close()
    return InitDatabaseResult(
        database=database,
        schema=target_schema,
        database_created=created,
        migrations=tuple(applied),
        masked_dsn=mask_dsn(url),
    )


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create the Pioneer database if needed and apply migrations."
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="override DATABASE_URL (defaults to the environment / .env value)",
    )
    parser.add_argument(
        "--schema",
        default=None,
        help="schema the migrations are applied to (defaults to DB_SCHEMA, 'public')",
    )
    parser.add_argument(
        "--migrations-dir",
        default=None,
        type=Path,
        help=f"directory of *.sql migrations (default: {MIGRATIONS_DIR})",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    args = _parse_args(argv)
    try:
        result = asyncio.run(
            init_database(args.database_url, schema=args.schema, migrations_dir=args.migrations_dir)
        )
    except InitDbError as exc:
        print(f"init_db failed: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        print("init_db interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - last-resort guard for a CLI
        print(f"init_db failed unexpectedly: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    state = "created" if result.database_created else "already exists"
    print(f"database {result.database!r} {state}")
    print(f"target: {result.masked_dsn}")
    print(f"schema: {result.schema}")
    print(
        "migrations applied: "
        + (", ".join(result.migrations) if result.migrations else "(none)")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
