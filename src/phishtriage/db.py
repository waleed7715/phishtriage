"""Database engine factory."""

from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from phishtriage.config import get_settings


def create_engine(url: str | None = None) -> AsyncEngine:
    """Async engine from the given URL, or from settings."""
    # TODO: url = url or get_settings().database_url.get_secret_value()
    url = url or get_settings().database_url.get_secret_value()

    # TODO: return create_async_engine(url, pool_pre_ping=True)
    return create_async_engine(url, pool_pre_ping=True)
