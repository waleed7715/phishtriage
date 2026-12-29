from collections.abc import Callable
from datetime import UTC, date, datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.sql import select

from phishtriage.intel.errors import IntelQuotaExceeded
from phishtriage.intel.tables import intel_quota


class DailyQuota:
    """An atomic per-source, per-UTC-day request counter in Postgres."""

    def __init__(
        self,
        engine: AsyncEngine,
        source: str,
        limit: int,
        *,
        today: Callable[[], date] = lambda: datetime.now(UTC).date(),
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be a positive integer")

        self._engine = engine
        self._source = source
        self._limit = limit
        self._today = today

    async def acquire(self) -> None:
        stmt = (
            insert(intel_quota)
            .values(source=self._source, day=self._today(), used=1)
            .on_conflict_do_update(
                index_elements=["source", "day"],
                set_={"used": intel_quota.c.used + 1},
                where=intel_quota.c.used < self._limit,
            )
            .returning(intel_quota.c.used)
        )

        async with self._engine.begin() as conn:
            if (await conn.execute(stmt)).first() is None:
                raise IntelQuotaExceeded(self._source, f"daily quota of {self._limit} used")

    async def used(self) -> int:
        stmt = select(intel_quota.c.used).where(
            intel_quota.c.source == self._source,
            intel_quota.c.day == self._today(),
        )

        async with self._engine.connect() as conn:
            value = (await conn.execute(stmt)).scalar()

        return value if value is not None else 0
