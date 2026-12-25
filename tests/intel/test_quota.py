"""Tests for the atomic daily quota."""

import asyncio
from datetime import date

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from phishtriage.intel.errors import IntelQuotaExceeded
from phishtriage.intel.quota import DailyQuota

pytestmark = pytest.mark.db

DAY = date(2026, 12, 1)


def _quota(
    engine: AsyncEngine, limit: int, day: date = DAY, source: str = "virustotal"
) -> DailyQuota:
    return DailyQuota(engine, source, limit, today=lambda: day)


async def test_spends_up_to_the_limit_then_refuses(db_engine: AsyncEngine) -> None:
    q = _quota(db_engine, 3)
    for _ in range(3):
        await q.acquire()
    with pytest.raises(IntelQuotaExceeded, match="virustotal: daily quota of 3 used"):
        await q.acquire()
    assert await q.used() == 3


async def test_a_new_day_starts_from_zero(db_engine: AsyncEngine) -> None:
    await _quota(db_engine, 1).acquire()
    tomorrow = _quota(db_engine, 1, day=date(2026, 12, 2))
    assert await tomorrow.used() == 0
    await tomorrow.acquire()


async def test_sources_are_independent(db_engine: AsyncEngine) -> None:
    await _quota(db_engine, 1, source="virustotal").acquire()
    await _quota(db_engine, 1, source="other").acquire()


async def test_concurrent_callers_never_overspend(db_engine: AsyncEngine) -> None:
    q = _quota(db_engine, 5)
    results = await asyncio.gather(*(q.acquire() for _ in range(12)), return_exceptions=True)
    assert sum(r is None for r in results) == 5
    assert sum(isinstance(r, IntelQuotaExceeded) for r in results) == 7
    assert await q.used() == 5


def test_limit_must_be_positive(db_engine: AsyncEngine) -> None:
    with pytest.raises(ValueError, match="limit"):
        DailyQuota(db_engine, "virustotal", 0)
