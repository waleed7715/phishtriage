"""Tests for the enrichment runner and snapshot serialization (no network)."""

import asyncio
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from phishtriage.intel.enrich import Enrichment, enrich, enrichment_from_dict, enrichment_to_dict
from phishtriage.intel.errors import IntelError, IntelQuotaExceeded, IntelUnavailable
from phishtriage.intel.indicators import IndicatorRefs
from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
DOMAIN = Indicator.domain("evil.xyz")
URL = Indicator.url("https://evil.xyz/login")
SHA = Indicator.sha256("d" * 64)


def _items(*indicators: Indicator) -> list[IndicatorRefs]:
    return [IndicatorRefs(i, ("url:0",), frozenset({"link"})) for i in indicators]


class Fake:
    """A stand-in client: answers from a script, records calls, can be slow or fail."""

    def __init__(
        self,
        source: str,
        kinds: set[IndicatorKind],
        *,
        delay: float = 0.0,
        fail: Exception | None = None,
        tracker: dict[str, int] | None = None,
    ) -> None:
        self.source = source
        self.kinds = frozenset(kinds)
        self.delay, self.fail = delay, fail
        self.calls: list[Indicator] = []
        self.tracker = tracker

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult:
        self.calls.append(indicator)
        if self.tracker is not None:
            self.tracker["now"] += 1
            self.tracker["max"] = max(self.tracker["max"], self.tracker["now"])
        try:
            await asyncio.sleep(self.delay)
            if self.fail is not None:
                raise self.fail
            return IntelResult(self.source, indicator, LookupStatus.FOUND, {"n": 1}, now or NOW)
        finally:
            if self.tracker is not None:
                self.tracker["now"] -= 1


# ---------- routing and results ----------


async def test_each_client_gets_only_its_kinds() -> None:
    rdap = Fake("rdap", {IndicatorKind.DOMAIN})
    bazaar = Fake("malwarebazaar", {IndicatorKind.SHA256})
    e = await enrich(_items(DOMAIN, URL, SHA), [rdap, bazaar], now=NOW)
    assert rdap.calls == [DOMAIN]
    assert bazaar.calls == [SHA]
    assert len(e.results) == 2
    assert e.errors == ()


async def test_nothing_to_do() -> None:
    assert await enrich([], [Fake("rdap", {IndicatorKind.DOMAIN})]) == Enrichment((), ())


async def test_intel_errors_are_collected_not_raised() -> None:
    clients = [
        Fake(
            "urlhaus",
            {IndicatorKind.URL},
            fail=IntelUnavailable("urlhaus", "HTTP 503 after 4 attempts"),
        ),
        Fake(
            "virustotal",
            {IndicatorKind.URL},
            fail=IntelQuotaExceeded("virustotal", "daily quota of 450 used"),
        ),
        Fake("threatfox", {IndicatorKind.URL}),
    ]
    e = await enrich(_items(URL), clients, now=NOW)
    assert [r.source for r in e.results] == ["threatfox"]
    assert sorted((type(x).__name__, x.source) for x in e.errors) == [
        ("IntelQuotaExceeded", "virustotal"),
        ("IntelUnavailable", "urlhaus"),
    ]


async def test_unexpected_exceptions_propagate() -> None:
    with pytest.raises(RuntimeError, match="bug"):
        await enrich(
            _items(DOMAIN), [Fake("rdap", {IndicatorKind.DOMAIN}, fail=RuntimeError("bug"))]
        )


async def test_results_are_in_a_stable_order() -> None:
    clients = [
        Fake(s, {IndicatorKind.DOMAIN, IndicatorKind.URL}, delay=d)
        for s, d in (("urlhaus", 0.02), ("rdap", 0.0))
    ]
    e = await enrich(_items(URL, DOMAIN), clients, now=NOW)
    assert [(r.source, r.indicator.kind.value) for r in e.results] == [
        ("rdap", "domain"),
        ("rdap", "url"),
        ("urlhaus", "domain"),
        ("urlhaus", "url"),
    ]


# ---------- limits ----------


async def test_concurrency_is_bounded() -> None:
    tracker = {"now": 0, "max": 0}
    client = Fake("rdap", {IndicatorKind.DOMAIN}, delay=0.02, tracker=tracker)
    items = _items(*(Indicator.domain(f"site{i}.xyz") for i in range(10)))
    await enrich(items, [client], concurrency=3)
    assert tracker["max"] <= 3
    assert len(client.calls) == 10


async def test_deadline_cuts_off_slow_lookups() -> None:
    fast = Fake("rdap", {IndicatorKind.DOMAIN})
    slow = Fake("urlhaus", {IndicatorKind.DOMAIN}, delay=10.0)
    start = time.monotonic()
    e = await enrich(_items(DOMAIN), [fast, slow], deadline=0.2)
    assert time.monotonic() - start < 2.0
    assert [r.source for r in e.results] == ["rdap"]
    (err,) = e.errors
    assert (err.source, err.reason) == ("urlhaus", "deadline exceeded")


# ---------- snapshots ----------


def _sample() -> Enrichment:
    return Enrichment(
        results=(
            IntelResult(
                "rdap",
                DOMAIN,
                LookupStatus.FOUND,
                {"registered": "2026-11-28T10:00:00+00:00", "statuses": []},
                NOW,
            ),
            IntelResult("urlhaus", URL, LookupStatus.NOT_FOUND, {}, NOW),
        ),
        errors=(
            IntelQuotaExceeded("virustotal", "daily quota of 450 used"),
            IntelUnavailable("threatfox", "HTTP 503 after 4 attempts"),
        ),
    )


def _error_key(e: IntelError) -> tuple[str, str, str]:
    return (type(e).__name__, e.source, e.reason)


def test_snapshot_round_trip() -> None:
    original = _sample()
    data: dict[str, Any] = enrichment_to_dict(original)
    loaded = enrichment_from_dict(data)
    assert loaded.results == original.results
    assert [_error_key(e) for e in loaded.errors] == [_error_key(e) for e in original.errors]


def test_snapshot_is_plain_json() -> None:
    import json

    data = enrichment_to_dict(_sample())
    assert json.loads(json.dumps(data)) == data
    assert data["errors"][0] == {
        "source": "virustotal",
        "type": "quota",
        "reason": "daily quota of 450 used",
    }


def test_snapshot_revalidates_indicators() -> None:
    data = enrichment_to_dict(_sample())
    data["results"][0]["value"] = "Not Normalized.XYZ"
    with pytest.raises(ValueError, match="domain"):
        enrichment_from_dict(data)
