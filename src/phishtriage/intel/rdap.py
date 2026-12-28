from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from tldextract import tldextract

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.client import CachedIntelClient
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import IntelHttpClient, RateLimiter
from phishtriage.intel.models import Indicator, IndicatorKind, LookupStatus

RDAP_BASE = "https://rdap.org"
RDAP_HOST = "rdap.org"

_ICANN = tldextract.TLDExtract(suffix_list_urls=())


def icann_domain(domain: str) -> str:
    """The domain a registry actually holds: offers4u.sa.com -> sa.com."""

    ext = _ICANN(domain)
    return ext.top_domain_under_public_suffix or domain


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
        limiter=RateLimiter(1, 1.0),
        **overrides,
    )


class RdapClient(CachedIntelClient):
    source = "rdap"
    kinds = frozenset([IndicatorKind.DOMAIN])
    found_ttl = timedelta(days=7)
    not_found_ttl = timedelta(days=1)

    def __init__(self, http: IntelHttpClient, cache: IntelCache | None) -> None:
        super().__init__(http, cache)
        self._no_server: set[str] = set()

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        queried = icann_domain(indicator.value)
        tld = queried.rsplit(".", 1)[-1].lower()

        if tld in self._no_server:
            raise IntelUnavailable(self.source, f"no RDAP server for .{tld}")

        reply = await self._http.request("GET", f"/domain/{queried}")

        if reply.status == 404:
            if urlsplit(reply.url).hostname == RDAP_HOST:
                self._no_server.add(tld)
                raise IntelUnavailable(self.source, f"no RDAP server for .{tld}")

            return LookupStatus.NOT_FOUND, {}

        if reply.status != 200:
            raise IntelUnavailable(self.source, f"HTTP {reply.status}")

        data = _summarize(self._json_object(reply))

        if queried != indicator.value:
            data["queried_domain"] = queried

        return LookupStatus.FOUND, data
