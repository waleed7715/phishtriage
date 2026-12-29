"""Tests for the CachedIntelClient base: kind checks, caching flow, JSON helper."""

from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import pytest

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.client import CachedIntelClient
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import HttpReply, IntelHttpClient
from phishtriage.intel.models import Indicator, IndicatorKind, LookupStatus

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
DOMAIN = Indicator.domain("evil.xyz")


class FakeClient(CachedIntelClient):
    source = "fake"
    kinds = frozenset({IndicatorKind.DOMAIN, IndicatorKind.URL})
    found_ttl = timedelta(hours=12)
    not_found_ttl = timedelta(hours=1)

    script: ClassVar[list[tuple[LookupStatus, dict[str, Any]] | Exception]]

    def __init__(self, cache: IntelCache | None = None) -> None:
        super().__init__(IntelHttpClient("fake", "https://fake.test"), cache)
        self.calls = 0

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        step = self.script[self.calls]
        self.calls += 1
        if isinstance(step, Exception):
            raise step
        return step


def _client(
    *steps: tuple[LookupStatus, dict[str, Any]] | Exception, cache: IntelCache | None = None
) -> FakeClient:
    FakeClient.script = list(steps)
    return FakeClient(cache)


# ---------- without a cache ----------


async def test_unsupported_kind_is_rejected() -> None:
    with pytest.raises(ValueError, match="fake supports domain, url lookups, not ip"):
        await _client().lookup(Indicator.ip("192.0.2.1"), now=NOW)


async def test_result_is_built_from_fetch() -> None:
    r = await _client((LookupStatus.FOUND, {"k": "v"})).lookup(DOMAIN, now=NOW)
    assert (r.source, r.indicator, r.status, r.data, r.fetched_at, r.cached) == (
        "fake",
        DOMAIN,
        LookupStatus.FOUND,
        {"k": "v"},
        NOW,
        False,
    )


def test_json_object_helper() -> None:
    c = _client()
    assert c._json_object(HttpReply(200, {}, b'{"a": 1}')) == {"a": 1}
    for body in (b"[1, 2]", b"not json", b"\xff\xfe"):
        with pytest.raises(IntelUnavailable, match="fake: invalid response"):
            c._json_object(HttpReply(200, {}, body))


# ---------- with a cache (database) ----------


@pytest.mark.db
async def test_cache_hit_skips_fetch(cache: IntelCache) -> None:
    c = _client((LookupStatus.FOUND, {"k": 1}), cache=cache)
    await c.lookup(DOMAIN, now=NOW)
    second = await c.lookup(DOMAIN, now=NOW + timedelta(hours=1))
    assert c.calls == 1
    assert second.cached is True


@pytest.mark.db
async def test_ttls_depend_on_status(cache: IntelCache) -> None:
    c = _client((LookupStatus.NOT_FOUND, {}), (LookupStatus.FOUND, {}), cache=cache)
    await c.lookup(DOMAIN, now=NOW)  # not_found, 1 h
    await c.lookup(DOMAIN, now=NOW + timedelta(minutes=59))  # cached
    await c.lookup(DOMAIN, now=NOW + timedelta(hours=1))  # expired → fetch 2 (found, 12 h)
    await c.lookup(DOMAIN, now=NOW + timedelta(hours=12))  # still cached
    assert c.calls == 2


@pytest.mark.db
async def test_failures_propagate_and_are_not_cached(cache: IntelCache) -> None:
    c = _client(IntelUnavailable("fake", "down"), (LookupStatus.FOUND, {}), cache=cache)
    with pytest.raises(IntelUnavailable):
        await c.lookup(DOMAIN, now=NOW)
    assert (await c.lookup(DOMAIN, now=NOW)).status is LookupStatus.FOUND
    assert c.calls == 2
