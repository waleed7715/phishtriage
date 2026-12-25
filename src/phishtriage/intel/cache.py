"""Postgres-backed cache for intel lookups. Stores what it's given, for as long as it's told."""

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus
from phishtriage.intel.tables import intel_cache


class IntelCache:
    def __init__(self, engine: AsyncEngine, max_data_bytes: int = 64 * 1024) -> None:
        self._engine = engine
        self._max_data_bytes = max_data_bytes

    async def get(
        self, source: str, indicator: Indicator, now: datetime | None = None
    ) -> IntelResult | None:
        """The cached result or None if not found or expired."""

        now = now or datetime.now(UTC)

        stmt = select(intel_cache).where(
            intel_cache.c.source == source,
            intel_cache.c.kind == indicator.kind.value,
            intel_cache.c.value == indicator.value,
            intel_cache.c.expires_at > now,
        )
        async with self._engine.connect() as conn:
            row = (await conn.execute(stmt)).first()

        if row is None:
            return None

        return IntelResult(
            source=row.source,
            indicator=Indicator(IndicatorKind(row.kind), row.value),
            status=LookupStatus(row.status),
            data=row.data,
            fetched_at=row.fetched_at,
            cached=True,
        )

    async def put(self, result: IntelResult, ttl: timedelta) -> None:
        """Insert or replace the cached result for (source, kind, value)."""

        size = len(json.dumps(result.data))

        if size > self._max_data_bytes:
            raise ValueError(
                f"intel data too large to cache: {size} bytes > {self._max_data_bytes}"
            )

        values = {
            "source": result.source,
            "kind": str(result.indicator.kind),
            "value": result.indicator.value,
            "status": str(result.status),
            "data": result.data,
            "fetched_at": result.fetched_at,
            "expires_at": result.fetched_at + ttl,
        }

        stmt = insert(intel_cache).values(**values)
        stmt = stmt.on_conflict_do_update(
            index_elements=["source", "kind", "value"],
            set_={
                key: getattr(stmt.excluded, key)
                for key in ("status", "data", "fetched_at", "expires_at")
            },
        )
        async with self._engine.begin() as conn:
            await conn.execute(stmt)

    async def purge_expired(self, now: datetime | None = None) -> int:
        """Delete entries that have expired; return how many were removed."""

        now = now or datetime.now(UTC)

        stmt = delete(intel_cache).where(intel_cache.c.expires_at <= now)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            return result.rowcount
