from datetime import UTC, datetime, timedelta
from typing import Any

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import IntelHttpClient, RateLimiter
from phishtriage.intel.models import Indicator, IntelResult, LookupStatus

RDAP_BASE = "https://rdap.org"
FOUND_TTL = timedelta(days=7)
NOT_FOUND_TTL = timedelta(days=1)


def _iso_utc(value: object) -> str | None:
    """'2026-11-28T10:00:00Z' → '2026-11-28T10:00:00+00:00'; None if not a parseable date."""

    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)

    return dt.astimezone(UTC).isoformat()


def _registrar(entities: object) -> str | None:
    """Extract the registrar name from its vCard."""

    if not isinstance(entities, list):
        return None

    for entity in entities:
        roles = entity.get("roles")

        if not isinstance(roles, list) or "registrar" not in roles:
            continue

        vcard = entity.get("vcardArray")

        if isinstance(vcard, list) and len(vcard) > 1:
            entries = vcard[1]

            if isinstance(entries, list):
                for entry in entries:
                    if (
                        isinstance(entry, list)
                        and len(entry) >= 4
                        and entry[0] == "fn"
                        and isinstance(entry[3], str)
                    ):
                        return entry[3]

    return None


def _summarize(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract useful fields from an RDAP response."""

    events = payload.get("events")
    dates = {}

    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue

            action = event.get("eventAction")

            if action in ("registration", "expiration", "last changed"):
                dates[action] = _iso_utc(event.get("eventDate"))

    statuses = payload.get("status")

    if not isinstance(statuses, list):
        statuses = []

    registrar = _registrar(payload.get("entities"))

    return {
        "registered": dates.get("registration"),
        "expires": dates.get("expiration"),
        "last_changed": dates.get("last changed"),
        "registrar": registrar[:200] if registrar is not None else None,
        "statuses": [status.lower() for status in statuses[:10] if isinstance(status, str)],
    }


def make_rdap_http(**overrides: Any) -> IntelHttpClient:
    """IntelHttpClient configured for rdap.org with redirects on and polite rate limit."""

    return IntelHttpClient(
        "rdap",
        RDAP_BASE,
        headers={"Accept": "application/rdap+json"},
        follow_redirects=True,
        limiter=RateLimiter(5, 1.0),
        **overrides,
    )


class RdapClient:
    source = "rdap"

    def __init__(self, http: IntelHttpClient, cache: IntelCache | None = None) -> None:
        self._http = http
        self._cache = cache

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult:
        if indicator.kind is not indicator.kind.DOMAIN:
            raise ValueError(f"RdapClient only supports domain lookups, got {indicator.kind.value}")

        now = now or datetime.now(UTC)

        if self._cache is not None:
            cached = await self._cache.get(self.source, indicator, now)

            if cached:
                return cached

        reply = await self._http.request("GET", f"/domain/{indicator.value}")

        if reply.status == 404:
            status = LookupStatus.NOT_FOUND
            data = {}

        elif reply.status == 200:
            try:
                payload = reply.json()
            except ValueError as e:
                raise IntelUnavailable(self.source, "invalid RDAP response") from e

            if not isinstance(payload, dict):
                raise IntelUnavailable(self.source, "invalid RDAP response")

            status = LookupStatus.FOUND
            data = _summarize(payload)

        else:
            raise IntelUnavailable(self.source, f"HTTP {reply.status}")

        result = IntelResult(
            source=self.source,
            indicator=indicator,
            status=status,
            data=data,
            fetched_at=now,
        )

        if self._cache is not None:
            await self._cache.put(
                result, FOUND_TTL if status == LookupStatus.FOUND else NOT_FOUND_TTL
            )

        return result
