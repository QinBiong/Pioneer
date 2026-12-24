-- 001_init.sql: users table for registration/login.
-- Unqualified on purpose: the effective schema comes from the connection's
-- search_path (Settings.DB_SCHEMA), which keeps test schemas isolated.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
