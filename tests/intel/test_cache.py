"""Tests for IntelCache against the real test database."""

from datetime import UTC, datetime, timedelta

import pytest

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.models import Indicator, IntelResult, LookupStatus

pytestmark = pytest.mark.db

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
DOMAIN = Indicator.domain("evil.xyz")


def _result(
    status: LookupStatus = LookupStatus.FOUND,
    data: dict[str, object] | None = None,
    source: str = "rdap",
    at: datetime = T0,
) -> IntelResult:
    return IntelResult(source, DOMAIN, status, data if data is not None else {"age_days": 3}, at)


async def test_miss_returns_none(cache: IntelCache) -> None:
    assert await cache.get("rdap", DOMAIN, now=T0) is None


async def test_put_then_get(cache: IntelCache) -> None:
    await cache.put(
        _result(data={"registered": "2026-11-28", "nested": {"a": [1, 2]}}), timedelta(days=1)
    )
    got = await cache.get("rdap", DOMAIN, now=T0 + timedelta(hours=1))
    assert got is not None
    assert got.cached is True
    assert got.status is LookupStatus.FOUND
    assert got.data == {"registered": "2026-11-28", "nested": {"a": [1, 2]}}
    assert got.fetched_at == T0
    assert got.indicator == DOMAIN


async def test_expired_entries_are_ignored(cache: IntelCache) -> None:
    await cache.put(_result(), timedelta(hours=1))
    assert await cache.get("rdap", DOMAIN, now=T0 + timedelta(minutes=59)) is not None
    assert await cache.get("rdap", DOMAIN, now=T0 + timedelta(hours=1)) is None


async def test_not_found_is_cached_too(cache: IntelCache) -> None:
    await cache.put(_result(status=LookupStatus.NOT_FOUND, data={}), timedelta(hours=6))
    got = await cache.get("rdap", DOMAIN, now=T0)
    assert got is not None
    assert got.status is LookupStatus.NOT_FOUND


async def test_put_replaces_an_existing_entry(cache: IntelCache) -> None:
    await cache.put(_result(data={"v": 1}), timedelta(days=1))
    await cache.put(_result(data={"v": 2}, at=T0 + timedelta(hours=2)), timedelta(days=1))
    got = await cache.get("rdap", DOMAIN, now=T0 + timedelta(hours=3))
    assert got is not None
    assert got.data == {"v": 2}
    assert got.fetched_at == T0 + timedelta(hours=2)


async def test_sources_are_independent(cache: IntelCache) -> None:
    await cache.put(_result(source="rdap"), timedelta(days=1))
    assert await cache.get("urlhaus", DOMAIN, now=T0) is None


async def test_purge_expired(cache: IntelCache) -> None:
    await cache.put(_result(source="rdap"), timedelta(hours=1))
    await cache.put(_result(source="urlhaus"), timedelta(days=1))
    assert await cache.purge_expired(now=T0 + timedelta(hours=2)) == 1
    assert await cache.get("urlhaus", DOMAIN, now=T0 + timedelta(hours=2)) is not None


async def test_oversized_data_is_rejected(cache: IntelCache) -> None:
    with pytest.raises(ValueError, match="too large"):
        await cache.put(_result(data={"blob": "x" * 70_000}), timedelta(days=1))
