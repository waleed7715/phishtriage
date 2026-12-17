"""Migrations apply cleanly and can be rolled back."""

import argparse

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, text

from phishtriage.config import Settings


def _test_url() -> str | None:
    try:
        s = Settings()  # type: ignore[call-arg]
    except ValidationError:
        return None
    return s.test_database_url.get_secret_value() if s.test_database_url else None


URL = _test_url()
pytestmark = [pytest.mark.db, pytest.mark.skipif(URL is None, reason="TEST_DATABASE_URL not set")]


def _alembic(url: str) -> Config:
    cfg = Config("alembic.ini")
    cfg.cmd_opts = argparse.Namespace(x=[f"url={url}"])
    return cfg


def test_upgrade_then_downgrade() -> None:
    assert URL is not None
    command.upgrade(_alembic(URL), "head")
    engine = create_engine(URL)
    try:
        with engine.connect() as conn:
            insp = inspect(conn)
            assert "intel_cache" in insp.get_table_names()
            assert {c["name"] for c in insp.get_columns("intel_cache")} == {
                "source",
                "kind",
                "value",
                "status",
                "data",
                "fetched_at",
                "expires_at",
            }
            assert insp.get_pk_constraint("intel_cache")["constrained_columns"] == [
                "source",
                "kind",
                "value",
            ]
            assert (
                conn.execute(text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")).scalar()
                == 1
            )
            assert "intel_quota" in insp.get_table_names()
        command.downgrade(_alembic(URL), "base")
        with engine.connect() as conn:
            assert "intel_cache" not in inspect(conn).get_table_names()
    finally:
        command.upgrade(_alembic(URL), "head")
        engine.dispose()
