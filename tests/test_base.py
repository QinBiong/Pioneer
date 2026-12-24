"""Unit tests for the base layer: config, DSN handling, security, migrations.

Nothing here needs a running PostgreSQL server.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import jwt
import pytest
from pydantic import ValidationError

from app.config import DEV_JWT_SECRET, Settings, get_settings, mask_secret_url
from app.db import (
    MIGRATIONS_DIR,
    DatabaseError,
    MigrationError,
    PoolNotInitializedError,
    apply_migrations,
    database_name,
    get_pool,
    mask_dsn,
    normalize_dsn,
    safe_error_text,
)
from app.security import (
    ExpiredTokenError,
    InvalidPasswordHashError,
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

FAKE_DSN = "postgresql+asyncpg://unit_user:unit-test-password@127.0.0.1:5432/pioneer"
FAKE_PASSWORD = "unit-test-password"


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    """Pin configuration for this module so tests never read the real .env."""
    monkeypatch.setenv("DATABASE_URL", FAKE_DSN)
    monkeypatch.setenv("JWT_SECRET", "unit-test-signing-secret-0123456789abcdef")
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("JWT_EXPIRE_SECONDS", "3600")
    monkeypatch.setenv("DB_SCHEMA", "public")
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


class RecordingConnection:
    """Duck-typed stand-in for an asyncpg connection."""

    def __init__(self, error: Exception | None = None) -> None:
        self.statements: list[str] = []
        self._error = error

    async def execute(self, sql: str, *args: object) -> None:
        self.statements.append(sql)
        if self._error is not None:
            raise self._error


# --- config ---------------------------------------------------------------


def test_settings_reads_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://someone@db-host:6543/otherdb")
    monkeypatch.setenv("JWT_SECRET", "from-env")
    monkeypatch.setenv("DB_SCHEMA", "auth")
    loaded = Settings(_env_file=None)
    assert loaded.database_url == "postgresql://someone@db-host:6543/otherdb"
    assert loaded.jwt_secret == "from-env"
    assert loaded.db_schema == "auth"


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("JWT_ALGORITHM", raising=False)
    monkeypatch.delenv("JWT_EXPIRE_SECONDS", raising=False)
    monkeypatch.delenv("DB_SCHEMA", raising=False)
    loaded = Settings(_env_file=None, database_url="postgresql://u@h/db")
    assert loaded.jwt_algorithm == "HS256"
    assert loaded.jwt_expire_seconds == 3600
    assert isinstance(loaded.jwt_expire_seconds, int)
    assert loaded.db_schema == "public"
    assert loaded.jwt_secret == DEV_JWT_SECRET
    assert loaded.uses_dev_jwt_secret is True
    # Long enough that PyJWT does not warn about a weak HS256 key.
    assert len(DEV_JWT_SECRET.encode()) >= 32


def test_settings_requires_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_repr_masks_credentials() -> None:
    text = repr(get_settings())
    assert FAKE_PASSWORD not in text
    assert "***" in text
    assert str(get_settings()) == text


def test_mask_secret_url() -> None:
    assert mask_secret_url("postgresql://u:pw@h:5432/db") == "postgresql://u:***@h:5432/db"
    assert mask_secret_url("postgresql://u@h/db") == "postgresql://u@h/db"
    assert mask_secret_url("not-a-url") == "not-a-url"


# --- DSN helpers ----------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("postgresql://u:p@h:5432/db", "postgresql://u:p@h:5432/db"),
        ("postgresql+asyncpg://u:p@h:5432/db", "postgresql://u:p@h:5432/db"),
        ("postgres://u:p@h/db", "postgresql://u:p@h/db"),
        ("POSTGRESQL+ASYNCPG://u:p@h/db", "postgresql://u:p@h/db"),
        ("  postgresql://u:p@h/db  ", "postgresql://u:p@h/db"),
        ("postgresql://u:p@h/db?ssl=require", "postgresql://u:p@h/db?ssl=require"),
    ],
)
def test_normalize_dsn(raw: str, expected: str) -> None:
    assert normalize_dsn(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "mysql://u:p@h/db", "u:p@h/db", "sqlite:///x.db"])
def test_normalize_dsn_rejects_other_schemes(raw: str) -> None:
    with pytest.raises(DatabaseError):
        normalize_dsn(raw)


def test_mask_dsn_hides_password() -> None:
    assert mask_dsn(FAKE_DSN) == "postgresql://unit_user:***@127.0.0.1:5432/pioneer"
    assert mask_dsn("nonsense") == "<invalid-database-url>"


def test_database_name() -> None:
    assert database_name(FAKE_DSN) == "pioneer"
    assert database_name("postgresql://u:p@h:5432/pioneer?ssl=require") == "pioneer"
    with pytest.raises(DatabaseError):
        database_name("postgresql://u:p@h:5432/")


def test_safe_error_text_scrubs_credentials() -> None:
    message = f'connection to "{FAKE_DSN}" failed with password "{FAKE_PASSWORD}"'
    cleaned = safe_error_text(message, FAKE_DSN)
    assert FAKE_PASSWORD not in cleaned
    assert "unit_user:***@" in cleaned


def test_get_pool_before_init_raises() -> None:
    with pytest.raises(PoolNotInitializedError):
        get_pool()


# --- migrations -----------------------------------------------------------


def test_repo_migration_is_idempotent_ddl() -> None:
    sql = (MIGRATIONS_DIR / "001_init.sql").read_text(encoding="utf-8").lower()
    assert "create table if not exists users" in sql
    assert "bigserial primary key" in sql
    assert "unique" in sql
    assert "timestamptz not null default now()" in sql
    assert "public." not in sql  # schema comes from search_path


@pytest.mark.anyio
async def test_apply_migrations_runs_files_in_name_order(tmp_path: Path) -> None:
    (tmp_path / "002_second.sql").write_text("SELECT 2;", encoding="utf-8")
    (tmp_path / "001_first.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    conn = RecordingConnection()

    applied = await apply_migrations(conn, tmp_path)  # type: ignore[arg-type]

    assert applied == ["001_first.sql", "002_second.sql"]
    assert conn.statements == ["SELECT 1;", "SELECT 2;"]


@pytest.mark.anyio
async def test_apply_migrations_wraps_sql_errors(tmp_path: Path) -> None:
    (tmp_path / "001_bad.sql").write_text("SELECT broken;", encoding="utf-8")
    conn = RecordingConnection(error=asyncpg.UndefinedColumnError("column does not exist"))

    with pytest.raises(MigrationError, match="001_bad.sql"):
        await apply_migrations(conn, tmp_path)  # type: ignore[arg-type]


@pytest.mark.anyio
async def test_apply_migrations_requires_directory(tmp_path: Path) -> None:
    with pytest.raises(MigrationError, match="not found"):
        await apply_migrations(RecordingConnection(), tmp_path / "missing")  # type: ignore[arg-type]


# --- password hashing -----------------------------------------------------


def test_hash_password_roundtrip() -> None:
    stored = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", stored) is True
    assert verify_password("Correct horse battery staple", stored) is False


def test_hash_password_uses_random_salt() -> None:
    first = hash_password("same-password")
    second = hash_password("same-password")
    assert first != second
    assert verify_password("same-password", first) is True
    assert verify_password("same-password", second) is True


def test_hash_password_is_self_describing() -> None:
    stored = hash_password("whatever-123")
    scheme, n, r, p, salt, digest = stored.split("$")
    assert scheme == "scrypt"
    assert int(n) >= 2**14 and int(r) >= 8 and int(p) >= 1
    assert salt and digest
    assert "whatever-123" not in stored


def test_hash_password_rejects_empty_and_non_str() -> None:
    with pytest.raises(ValueError):
        hash_password("")
    with pytest.raises(TypeError):
        hash_password(b"bytes")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "plaintext-password",
        "bcrypt$2b$12$salt$hash",
        "scrypt$16384$8$1$salt",
        "scrypt$abc$8$1$c2FsdA$aGFzaA",
        "scrypt$0$8$1$c2FsdA$aGFzaA",
        "scrypt$16384$8$1$!!!not-base64!!!$aGFzaA",
    ],
)
def test_verify_password_rejects_malformed_hashes(stored: str) -> None:
    with pytest.raises(InvalidPasswordHashError):
        verify_password("whatever-123", stored)


# --- tokens ---------------------------------------------------------------


def test_create_and_decode_token() -> None:
    token = create_access_token(42)
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert payload["exp"] - payload["iat"] == 3600
    assert payload["exp"] > time.time()


def test_token_subject_is_always_a_string() -> None:
    assert decode_access_token(create_access_token("7"))["sub"] == "7"
    assert decode_access_token(create_access_token(7))["sub"] == "7"


def test_custom_expiry_is_honoured() -> None:
    payload = decode_access_token(create_access_token("1", expires_seconds=30))
    assert payload["exp"] - payload["iat"] == 30


def test_expired_token_raises() -> None:
    token = create_access_token("1", expires_seconds=-1)
    with pytest.raises(ExpiredTokenError):
        decode_access_token(token)


def test_tampered_token_raises() -> None:
    token = create_access_token("1")
    header, payload, signature = token.split(".")

    flipped_payload = ("A" if payload[0] != "A" else "B") + payload[1:]
    flipped_signature = ("A" if signature[0] != "A" else "B") + signature[1:]

    with pytest.raises(InvalidTokenError):
        decode_access_token(".".join([header, flipped_payload, signature]))
    with pytest.raises(InvalidTokenError):
        decode_access_token(".".join([header, payload, flipped_signature]))


def test_token_signed_with_another_secret_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    token = create_access_token("1")
    monkeypatch.setenv("JWT_SECRET", "a-completely-different-secret-0123456789")
    get_settings.cache_clear()
    with pytest.raises(InvalidTokenError):
        decode_access_token(token)


@pytest.mark.parametrize("token", ["", "   ", "not.a.jwt", "abc123"])
def test_garbage_tokens_raise(token: str) -> None:
    with pytest.raises(InvalidTokenError):
        decode_access_token(token)


def test_token_without_subject_is_rejected() -> None:
    secret = get_settings().jwt_secret
    token = jwt.encode({"exp": int(time.time()) + 60}, secret, algorithm="HS256")
    with pytest.raises(InvalidTokenError):
        decode_access_token(token)
