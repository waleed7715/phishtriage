from datetime import timedelta
from typing import Any

from phishtriage.intel.client import CachedIntelClient
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import HttpReply, IntelHttpClient, RateLimiter
from phishtriage.intel.models import Indicator, IndicatorKind, LookupStatus

URLHAUS_BASE = "https://urlhaus-api.abuse.ch"
THREATFOX_BASE = "https://threatfox-api.abuse.ch"
MALWAREBAZAAR_BASE = "https://mb-api.abuse.ch"


def make_abusech_http(
    source: str, base_url: str, auth_key: str, **overrides: Any
) -> IntelHttpClient:
    """IntelHttpClient for one abusech service: Auth-Key header, polite rate limit, no redirects."""
    return IntelHttpClient(
        source,
        base_url,
        headers={"Accept": "application/json"},
        secret_headers={"Auth-Key": auth_key},
        limiter=RateLimiter(2, 1.0),
        **overrides,
    )


def _text(value: object, limit: int = 200) -> str | None:
    """A non-empty string, stripped and cut to `limit`; None for anything else."""

    if isinstance(value, str):
        value = value.strip()

        if value:
            return value[:limit]

    return None


def _strings(value: object, limit: int = 10) -> list[str]:
    """Distinct non-empty strings from a list, in order, each cut to 200 chars, at most `limit`."""

    if isinstance(value, list):
        seen: set[str] = set()
        result: list[str] = []

        for item in value:
            text = _text(item)

            if text and text not in seen:
                seen.add(text)
                result.append(text)

                if len(result) >= limit:
                    break

        return result

    return []


def _int(value: object) -> int | None:
    """An int, or None for anything else."""

    if isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value

    if isinstance(value, (str, bytes, bytearray)):
        try:
            return int(value)
        except (ValueError, OverflowError):
            return None

    return None


class _AbuseChClient(CachedIntelClient):
    """Shared reply handling for abuse.ch APIs."""

    def _payload(self, reply: HttpReply) -> dict[str, Any]:
        """Non-200 → IntelUnavailable('HTTP n'); else the JSON object."""

        if reply.status != 200:
            raise IntelUnavailable(self.source, f"HTTP {reply.status}")

        return self._json_object(reply)

    def _status(self, payload: dict[str, Any], found: str, not_found: str) -> LookupStatus:
        """Map query_status to FOUND / NOT_FOUND; anything else is IntelUnavailable."""

        qs = payload.get("query_status")

        if qs == found:
            return LookupStatus.FOUND

        if qs == not_found:
            return LookupStatus.NOT_FOUND

        raise IntelUnavailable(self.source, f"unexpected query_status {_text(qs, 40)!r}")


class UrlhausClient(_AbuseChClient):
    """URLhaus: is this URL, domain or IP known to distribute malware?"""

    source = "urlhaus"
    kinds = frozenset({IndicatorKind.URL, IndicatorKind.DOMAIN, IndicatorKind.IP})
    found_ttl = timedelta(hours=12)
    not_found_ttl = timedelta(hours=6)

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        if indicator.kind is IndicatorKind.URL:
            reply = await self._http.request("POST", "/v1/url/", data={"url": indicator.value})

        else:
            reply = await self._http.request("POST", "/v1/host/", data={"host": indicator.value})

        payload = self._payload(reply)
        status = self._status(payload, "ok", "no_results")

        if status is LookupStatus.NOT_FOUND:
            return status, {}

        summary = (
            _urlhaus_url(payload) if indicator.kind is IndicatorKind.URL else _urlhaus_host(payload)
        )

        return status, summary


def _urlhaus_url(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "threat": _text(payload.get("threat")),
        "url_status": _text(payload.get("url_status")),
        "tags": _strings(payload.get("tags")),
        "date_added": _text(payload.get("date_added")),
    }


def _urlhaus_host(payload: dict[str, Any]) -> dict[str, Any]:
    raw = payload.get("urls")
    entries = [u for u in raw if isinstance(u, dict)] if isinstance(raw, list) else []

    threats: list[object] = []
    tags: list[object] = []

    for entry in entries:
        threats.append(entry.get("threat"))

        if isinstance(entry.get("tags"), list):
            tags.extend(entry["tags"])

    count = _int(payload.get("url_count"))

    return {
        "url_count": count if count is not None else len(entries),
        "online_count": sum(1 for e in entries if e.get("url_status") == "online"),
        "threats": _strings(threats),
        "tags": _strings(tags),
        "firstseen": _text(payload.get("firstseen")),
    }


class ThreatFoxClient(_AbuseChClient):
    """ThreatFox: is this indicator known, and for which malware?"""

    source = "threatfox"
    kinds = frozenset({IndicatorKind.URL, IndicatorKind.DOMAIN, IndicatorKind.IP})
    found_ttl = timedelta(hours=12)
    not_found_ttl = timedelta(hours=6)

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        is_ip = indicator.kind is IndicatorKind.IP

        reply = await self._http.request(
            "POST",
            "/api/v1/",
            json={"query": "search_ioc", "search_term": indicator.value, "exact_match": not is_ip},
        )

        payload = self._payload(reply)
        status = self._status(payload, "ok", "no_result")

        if status is LookupStatus.NOT_FOUND:
            return status, {}

        raw = payload.get("data")
        entries = [e for e in raw if isinstance(e, dict)] if isinstance(raw, list) else []

        if is_ip:
            entries = [e for e in entries if _matches_ip(e.get("ioc"), indicator.value)]

        if not entries:
            return LookupStatus.NOT_FOUND, {}

        return LookupStatus.FOUND, _threatfox_summary(entries)


def _matches_ip(ioc: object, ip: str) -> bool:
    """True if the IOC is exactly this IP, or this IP with a port ('192.0.2.1:443')."""

    return isinstance(ioc, str) and (ioc == ip or ioc.startswith(ip + ":"))


def _threatfox_summary(entries: list[dict[str, Any]]) -> dict[str, Any]:
    confidences = [c for e in entries if (c := _int(e.get("confidence_level"))) is not None]
    first_seen = [s for e in entries if (s := _text(e.get("first_seen"))) is not None]
    tags: list[object] = []

    for e in entries:
        if isinstance(e.get("tags"), list):
            tags.extend(e["tags"])

    return {
        "matches": len(entries),
        "malware": _strings([e.get("malware_printable") for e in entries]),
        "threat_types": _strings([e.get("threat_type") for e in entries]),
        "max_confidence": max(confidences) if confidences else None,
        "first_seen": min(first_seen) if first_seen else None,
        "tags": _strings(tags),
    }


class MalwareBazaarClient(_AbuseChClient):
    """MalwareBazaar: is this attachment a known malware sample?"""

    source = "malwarebazaar"
    kinds = frozenset({IndicatorKind.SHA256})
    found_ttl = timedelta(days=7)
    not_found_ttl = timedelta(days=1)

    async def _fetch(self, indicator: Indicator) -> tuple[LookupStatus, dict[str, Any]]:
        reply = await self._http.request(
            "POST", "/api/v1/", data={"query": "get_info", "hash": indicator.value}
        )

        payload = self._payload(reply)
        status = self._status(payload, "ok", "hash_not_found")

        if status is LookupStatus.NOT_FOUND:
            return status, {}

        raw = payload.get("data")

        first = raw[0] if isinstance(raw, list) and raw and isinstance(raw[0], dict) else {}

        return (
            status,
            {
                "signature": _text(first.get("signature")),
                "file_type": _text(first.get("file_type")),
                "first_seen": _text(first.get("first_seen")),
                "delivery_method": _text(first.get("delivery_method")),
                "tags": _strings(first.get("tags")),
            },
        )
