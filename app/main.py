"""FastAPI application factory and entry point.

Run with ``uvicorn app.main:app --reload`` after ``python3 scripts/init_db.py``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import login, protected, register
from app.db import close_pool, init_pool


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Own the connection pool for the lifetime of the app."""
    await init_pool()
    try:
        yield
    finally:
        await close_pool()


def create_app() -> FastAPI:
    """Build the application: health check plus the auth routers."""
    application = FastAPI(
        title="Pioneer Auth",
        version="0.1.0",
        lifespan=lifespan,
    )

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    application.include_router(register.router)
    application.include_router(login.router)
    application.include_router(protected.router)
    return application


app = create_app()
