"""Shared fixtures: a migrated test database, and a clean IntelCache per test."""

import argparse
from collections.abc import AsyncIterator

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from phishtriage.config import Settings
from phishtriage.db import create_engine
from phishtriage.intel.cache import IntelCache


def _test_url() -> str | None:
    try:
        s = Settings()  # type: ignore[call-arg]
    except ValidationError:
        return None
    return s.test_database_url.get_secret_value() if s.test_database_url else None


@pytest.fixture(scope="session")
def test_database_url() -> str:
    url = _test_url()
    if url is None:
        pytest.skip("TEST_DATABASE_URL not set")
    cfg = Config("alembic.ini")
    cfg.cmd_opts = argparse.Namespace(x=[f"url={url}"])
    command.upgrade(cfg, "head")
    return url


@pytest.fixture
async def db_engine(test_database_url: str) -> AsyncIterator[AsyncEngine]:
    engine = create_engine(test_database_url)
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE intel_cache, intel_quota"))
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def cache(db_engine: AsyncEngine) -> IntelCache:
    return IntelCache(db_engine)
