from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import HttpReply, IntelHttpClient
from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus


class CachedIntelClient(ABC):
    """Kind check, cache lookup, fetch and cache store, shared by every intel client."""

    source: ClassVar[str]
    kinds: ClassVar[frozenset[IndicatorKind]]
    found_ttl: ClassVar[timedelta]
    not_found_ttl: ClassVar[timedelta]

    def __init__(self, http: IntelHttpClient, cache: IntelCache | None = None) -> None:
        self._http = http
        self._cache = cache

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult:
        """Cached answer if fresh; otherwise ask the service, cache the answer, return it."""
        kinds = ", ".join(sorted(k.value for k in self.kinds))

        if indicator.kind not in self.kinds:
            raise ValueError(f"{self.source} supports {kinds} lookups, not {indicator.kind.value}")

        now = now or datetime.now(UTC)

        if self._cache is not None:
            cached = await self._cache.get(self.source, indicator, now)

            if cached:
                return cached

        status, data = await self._fetch(indicator)

        result = IntelResult(
            source=self.source,
            indicator=indicator,
            status=status,
            data=data,
            fetched_at=now,
        )

        if self._cache is not None:
            await self._cache.put(
                result, self.found_ttl if status == LookupStatus.FOUND else self.not_found_ttl
            )

        return result

    @abstractmethod
    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        """Ask the service. Return (status, summarized data), or raise IntelUnavailable."""

    def _json_object(self, reply: HttpReply) -> dict[str, Any]:
        """The reply body as a JSON object, or IntelUnavailable('invalid response')."""
        try:
            payload = reply.json()
        except ValueError as e:
            raise IntelUnavailable(self.source, "invalid response") from e

        if not isinstance(payload, dict):
            raise IntelUnavailable(self.source, "invalid response")

        return payload
