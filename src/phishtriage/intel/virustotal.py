import base64
from datetime import UTC, datetime, timedelta
from typing import Any

from phishtriage.intel.client import CachedIntelClient
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.fields import int_field, strings_list, text_field
from phishtriage.intel.http import Acquirer, Chain, IntelHttpClient, RateLimiter
from phishtriage.intel.models import Indicator, IndicatorKind, LookupStatus
from phishtriage.intel.quota import DailyQuota

VT_BASE = "https://www.virustotal.com/api/v3"
VT_DAILY_LIMIT = 450
_STAT_KEYS = ("malicious", "suspicious", "harmless", "undetected")


def vt_url_id(url: str) -> str:
    """VirusTotal's identifier for a URL: unpadded URL-safe base64 of the URL."""

    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def make_virustotal_http(
    api_key: str,
    quota: DailyQuota | None = None,
    *,
    rate: Acquirer | None = None,
    **overrides: Any,
) -> IntelHttpClient:
    """x-apikey header, 4/min rate limit, optional daily quota, one retry at most."""

    rate = rate or RateLimiter(4, 60.0)
    limiter = Chain(rate, quota) if quota else rate

    return IntelHttpClient(
        "virustotal",
        VT_BASE,
        headers={"Accept": "application/json"},
        secret_headers={"x-apikey": api_key},
        limiter=limiter,
        max_retries=1,
        **overrides,
    )


class VirusTotalClient(CachedIntelClient):
    source = "virustotal"
    kinds = frozenset(
        {IndicatorKind.DOMAIN, IndicatorKind.IP, IndicatorKind.URL, IndicatorKind.SHA256}
    )
    found_ttl = timedelta(hours=24)
    not_found_ttl = timedelta(hours=24)

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        if indicator.kind is IndicatorKind.DOMAIN:
            reply = await self._http.request("GET", f"/domains/{indicator.value}")

        elif indicator.kind is IndicatorKind.IP:
            reply = await self._http.request("GET", f"/ip_addresses/{indicator.value}")

        elif indicator.kind is IndicatorKind.URL:
            reply = await self._http.request("GET", f"/urls/{vt_url_id(indicator.value)}")

        else:
            reply = await self._http.request("GET", f"/files/{indicator.value}")

        if reply.status == 404:
            return (LookupStatus.NOT_FOUND, {})

        if reply.status != 200:
            raise IntelUnavailable(self.source, f"HTTP {reply.status}")

        payload = self._json_object(reply)

        data = payload.get("data")
        if not isinstance(data, dict):
            data = {}

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            attributes = {}

        return (LookupStatus.FOUND, _vt_summary(attributes, indicator.kind))


def _iso_from_unix(value: object) -> str | None:
    """Convert a Unix timestamp to an ISO 8601 string, or None if not a number."""

    v = int_field(value)
    if v is None:
        return None

    try:
        return datetime.fromtimestamp(v, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _vt_summary(attributes: dict[str, Any], kind: IndicatorKind) -> dict[str, Any]:
    """The verdict-relevant fields of a VirusTotal object, by indicator kind."""

    # 1. Fields for every kind
    stats = attributes.get("last_analysis_stats")

    if not isinstance(stats, dict):
        stats = {}

    summary: dict[str, Any] = {name: int_field(stats.get(name)) or 0 for name in _STAT_KEYS}

    summary["reputation"] = int_field(attributes.get("reputation"))

    summary["last_analysis"] = _iso_from_unix(attributes.get("last_analysis_date"))

    # 2. Domains and URLs: vendor categories
    if kind in (IndicatorKind.DOMAIN, IndicatorKind.URL):
        categories = attributes.get("categories")
        summary["categories"] = (
            strings_list(list(categories.values())) if isinstance(categories, dict) else []
        )

    # 3. Domains only: creation date
    if kind is IndicatorKind.DOMAIN:
        summary["created"] = _iso_from_unix(attributes.get("creation_date"))

    # 4. Files only: threat label and file type
    if kind is IndicatorKind.SHA256:
        classification = attributes.get("popular_threat_classification")

        label = (
            classification.get("suggested_threat_label")
            if isinstance(classification, dict)
            else None
        )

        summary["threat_label"] = text_field(label)

        summary["file_type"] = text_field(attributes.get("type_description"))

    return summary
