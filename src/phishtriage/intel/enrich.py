import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from phishtriage.intel.errors import IntelError, IntelQuotaExceeded, IntelUnavailable
from phishtriage.intel.indicators import IndicatorRefs
from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus


class LookupClient(Protocol):
    """Anything that can look up indicators: every CachedIntelClient fits."""

    @property
    def source(self) -> str: ...

    @property
    def kinds(self) -> frozenset[IndicatorKind]: ...

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult: ...


@dataclass(frozen=True, slots=True)
class Enrichment:
    """Everything the intel sources said (or failed to say) about one email."""

    results: tuple[IntelResult, ...]
    errors: tuple[IntelError, ...]


async def enrich(
    items: Sequence[IndicatorRefs],
    clients: Sequence[LookupClient],
    *,
    now: datetime | None = None,
    concurrency: int = 8,
    deadline: float = 30.0,
) -> Enrichment:
    """Look up every indicator with every client that handles its kind"""

    pairs = [
        (client, item.indicator)
        for client in clients
        for item in items
        if item.indicator.kind in client.kinds
    ]

    if not pairs:
        return Enrichment((), ())

    semaphore = asyncio.Semaphore(concurrency)

    async def one(client: LookupClient, indicator: Indicator) -> IntelResult | IntelError:
        async with semaphore:
            try:
                return await client.lookup(indicator, now)
            except IntelError as e:
                return e

    task_info: dict[asyncio.Task[IntelResult | IntelError], tuple[str, Indicator]] = {}

    for client, indicator in pairs:
        task = asyncio.create_task(one(client, indicator))
        task_info[task] = (client.source, indicator)

    done, pending = await asyncio.wait(task_info, timeout=deadline)

    results: list[IntelResult] = []
    errors: list[IntelError] = []

    for task in pending:
        task.cancel()
        source, _ = task_info[task]
        errors.append(IntelUnavailable(source, "deadline exceeded"))

    if pending:
        await asyncio.gather(*pending, return_exceptions=True)  # let the cancellations finish

    for task in done:
        value = task.result()

        if isinstance(value, IntelError):
            errors.append(value)
        else:
            results.append(value)

    results.sort(key=lambda r: (r.source, r.indicator.kind.value, r.indicator.value))
    errors.sort(key=lambda e: (e.source, e.reason))

    return Enrichment(tuple(results), tuple(errors))


def enrichment_to_dict(e: Enrichment) -> dict[str, Any]:
    """Plain-JSON form of an Enrichment, for evidence snapshots."""

    return {
        "results": [
            {
                "source": r.source,
                "kind": r.indicator.kind.value,
                "value": r.indicator.value,
                "status": r.status.value,
                "data": r.data,
                "fetched_at": r.fetched_at.isoformat(),
            }
            for r in e.results
        ],
        "errors": [
            {
                "source": err.source,
                "type": "quota" if isinstance(err, IntelQuotaExceeded) else "unavailable",
                "reason": err.reason,
            }
            for err in e.errors
        ],
    }


def enrichment_from_dict(d: dict[str, Any]) -> Enrichment:
    """Rebuild an Enrichment from its JSON form, re-validating every indicator."""

    results = tuple(
        IntelResult(
            source=r["source"],
            indicator=Indicator(IndicatorKind(r["kind"]), r["value"]),  # re-validates
            status=LookupStatus(r["status"]),
            data=r["data"],
            fetched_at=datetime.fromisoformat(r["fetched_at"]),
            cached=False,
        )
        for r in d["results"]
    )
    errors: list[IntelError] = []

    for err in d["errors"]:
        cls = IntelQuotaExceeded if err["type"] == "quota" else IntelUnavailable
        errors.append(cls(err["source"], err["reason"]))

    return Enrichment(results, tuple(errors))
