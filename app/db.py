"""asyncpg connection pool, DSN handling and SQL migration runner."""

from __future__ import annotations

import logging
import re
import urllib.parse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import asyncpg

from app.config import Settings, get_settings, mask_secret_url

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"

_DSN_SCHEME_RE = re.compile(
    r"^(?P<scheme>postgres|postgresql)(?:\+(?P<driver>[a-z0-9_]+))?://",
    re.IGNORECASE,
)


class DatabaseError(RuntimeError):
    """Raised when the database cannot be reached or configured."""


class PoolNotInitializedError(DatabaseError):
    """Raised when a connection is requested before the pool exists."""


class MigrationError(DatabaseError):
    """Raised when a SQL migration cannot be applied."""


def normalize_dsn(url: str) -> str:
    """Return an asyncpg-compatible DSN for *url*.

    SQLAlchemy-style driver suffixes (``postgresql+asyncpg://``) are stripped and
    ``postgres://`` is rewritten to ``postgresql://``. User info, host, port,
    database name and query string are preserved verbatim.
    """
    text = (url or "").strip()
    if not text:
        raise DatabaseError("DATABASE_URL is empty")
    match = _DSN_SCHEME_RE.match(text)
    if match is None:
        raise DatabaseError(
            "DATABASE_URL must start with postgresql:// or postgres:// "
            "(a driver suffix such as postgresql+asyncpg:// is accepted)"
        )
    return "postgresql://" + text[match.end() :]


def mask_dsn(url: str) -> str:
    """Return *url* normalized and with its password masked, safe for logs."""
    try:
        return mask_secret_url(normalize_dsn(url))
    except DatabaseError:
        return "<invalid-database-url>"


def database_name(url: str) -> str:
    """Return the database name component of *url*."""
    parsed = urllib.parse.urlsplit(normalize_dsn(url))
    name = urllib.parse.unquote(parsed.path.lstrip("/"))
    if not name:
        raise DatabaseError(f"DATABASE_URL has no database name: {mask_dsn(url)}")
    return name


def safe_error_text(text: str, url: str) -> str:
    """Return *text* with the password and the full DSN of *url* masked.

    Applied to driver error messages before they reach logs or the CLI, so a
    failed connection can never print credentials.
    """
    try:
        normalized = normalize_dsn(url)
        password = urllib.parse.urlsplit(normalized).password
    except DatabaseError:
        normalized, password = url, None
    result = text
    if password:
        result = result.replace(password, "***")
    for candidate in (url, normalized):
        if candidate:
            result = result.replace(candidate, mask_secret_url(candidate))
    return result


def _server_settings(schema: str) -> dict[str, str]:
    """Connection parameters that make unqualified table names resolve in *schema*."""
    return {"search_path": schema}


_pool: asyncpg.Pool | None = None


async def init_pool(
    dsn: str | None = None,
    *,
    min_size: int = 1,
    max_size: int = 10,
    schema: str | None = None,
) -> asyncpg.Pool:
    """Create the global connection pool and return it.

    Calling this twice replaces the previous pool; the app lifespan owns the
    normal lifecycle.
    """
    global _pool
    settings: Settings = get_settings()
    url = dsn if dsn is not None else settings.database_url
    target_schema = schema if schema is not None else settings.db_schema
    try:
        pool = await asyncpg.create_pool(
            normalize_dsn(url),
            min_size=min_size,
            max_size=max_size,
            server_settings=_server_settings(target_schema),
        )
    except (asyncpg.PostgresError, OSError, ValueError) as exc:
        raise DatabaseError(
            f"cannot connect to database ({mask_dsn(url)}): "
            f"{type(exc).__name__}: {safe_error_text(str(exc), url)}"
        ) from exc
    if _pool is not None:
        await _pool.close()
    _pool = pool
    logger.info("database pool ready (schema=%s, max_size=%s)", target_schema, max_size)
    return pool


def get_pool() -> asyncpg.Pool:
    """Return the initialized pool or raise :class:`PoolNotInitializedError`."""
    if _pool is None:
        raise PoolNotInitializedError(
            "database pool is not initialized; call app.db.init_pool() first "
            "(the FastAPI lifespan does this on startup)"
        )
    return _pool


async def close_pool() -> None:
    """Close the global pool if one exists. Safe to call repeatedly."""
    global _pool
    pool, _pool = _pool, None
    if pool is not None:
        await pool.close()
        logger.info("database pool closed")


@asynccontextmanager
async def acquire() -> AsyncIterator[asyncpg.Connection]:
    """Borrow a connection from the global pool for the duration of the block."""
    async with get_pool().acquire() as connection:
        yield connection


#: Alias of :func:`acquire` for call sites that read better as ``get_connection``.
get_connection = acquire


async def apply_migrations(
    conn: asyncpg.Connection,
    migrations_dir: Path | str | None = None,
) -> list[str]:
    """Execute every ``*.sql`` file in *migrations_dir* in filename order.

    Migrations must be idempotent (``CREATE TABLE IF NOT EXISTS`` and friends), so
    re-running them against an up-to-date database is a no-op. Returns the names of
    the files that were executed.
    """
    directory = Path(migrations_dir) if migrations_dir is not None else MIGRATIONS_DIR
    if not directory.is_dir():
        raise MigrationError(f"migrations directory not found: {directory}")
    files = sorted(
        path for path in directory.iterdir() if path.is_file() and path.suffix == ".sql"
    )
    applied: list[str] = []
    for path in files:
        sql = path.read_text(encoding="utf-8")
        if not sql.strip():
            logger.warning("skipping empty migration %s", path.name)
            continue
        try:
            await conn.execute(sql)
        except asyncpg.PostgresError as exc:
            raise MigrationError(
                f"migration {path.name} failed: {type(exc).__name__}: {exc}"
            ) from exc
        applied.append(path.name)
        logger.info("applied migration %s", path.name)
    return applied
