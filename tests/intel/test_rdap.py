"""Tests for the RDAP client: parsing, redirects, errors, and caching."""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx

from phishtriage.intel.cache import IntelCache
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.models import Indicator, LookupStatus
from phishtriage.intel.rdap import RdapClient, make_rdap_http

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
DOMAIN = Indicator.domain("evil.xyz")
URL = "https://rdap.org/domain/evil.xyz"


async def _no_sleep(_seconds: float) -> None:
    return None


def _client(cache: IntelCache | None = None) -> RdapClient:
    return RdapClient(make_rdap_http(sleep=_no_sleep, max_retries=1), cache)


def _rdap(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "ldhName": "EVIL.XYZ",
        "status": ["Client Transfer Prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2026-11-28T10:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-11-28T10:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-11-29T08:15:00.123Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [["version", {}, "text", "4.0"], ["fn", {}, "text", "Namecheap, Inc."]],
                ],
            }
        ],
    }
    body.update(overrides)
    return body


# ---------- parsing ----------


@respx.mock
async def test_registration_details_are_summarized() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, json=_rdap()))
    r = await _client().lookup(DOMAIN, now=NOW)
    assert (r.source, r.status, r.cached, r.fetched_at) == ("rdap", LookupStatus.FOUND, False, NOW)
    assert r.data == {
        "registered": "2026-11-28T10:00:00+00:00",
        "expires": "2027-11-28T10:00:00+00:00",
        "last_changed": "2026-11-29T08:15:00.123000+00:00",
        "registrar": "Namecheap, Inc.",
        "statuses": ["client transfer prohibited"],
    }


@respx.mock
async def test_redirect_to_the_registry_is_followed() -> None:
    respx.get(URL).mock(
        return_value=httpx.Response(
            302, headers={"Location": "https://rdap.registry.test/domain/evil.xyz"}
        )
    )
    respx.get("https://rdap.registry.test/domain/evil.xyz").mock(
        return_value=httpx.Response(200, json=_rdap())
    )
    r = await _client().lookup(DOMAIN, now=NOW)
    assert r.data["registered"] == "2026-11-28T10:00:00+00:00"


@respx.mock
async def test_unknown_domain_is_not_found() -> None:
    respx.get(URL).mock(return_value=httpx.Response(404))
    r = await _client().lookup(DOMAIN, now=NOW)
    assert (r.status, r.data) == (LookupStatus.NOT_FOUND, {})


@respx.mock
async def test_missing_and_malformed_fields_are_absent_not_errors() -> None:
    body = _rdap(
        events=[{"eventAction": "registration", "eventDate": "not a date"}, "junk"],
        entities="junk",
        status=None,
    )
    respx.get(URL).mock(return_value=httpx.Response(200, json=body))
    r = await _client().lookup(DOMAIN, now=NOW)
    assert r.status is LookupStatus.FOUND
    assert r.data == {
        "registered": None,
        "expires": None,
        "last_changed": None,
        "registrar": None,
        "statuses": [],
    }


@respx.mock
async def test_naive_dates_are_treated_as_utc() -> None:
    body = _rdap(events=[{"eventAction": "registration", "eventDate": "2026-11-28T10:00:00"}])
    respx.get(URL).mock(return_value=httpx.Response(200, json=body))
    assert (await _client().lookup(DOMAIN, now=NOW)).data[
        "registered"
    ] == "2026-11-28T10:00:00+00:00"


# ---------- errors ----------


@pytest.mark.parametrize("status", [400, 403, 501])
@respx.mock
async def test_unsupported_answers_are_unavailable(status: int) -> None:
    respx.get(URL).mock(return_value=httpx.Response(status))
    with pytest.raises(IntelUnavailable, match=f"rdap: HTTP {status}"):
        await _client().lookup(DOMAIN, now=NOW)


@respx.mock
async def test_invalid_json_is_unavailable() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, content=b"<html>not rdap</html>"))
    with pytest.raises(IntelUnavailable, match="rdap: invalid response"):
        await _client().lookup(DOMAIN, now=NOW)


async def test_only_domains_are_accepted() -> None:
    with pytest.raises(ValueError, match="domain"):
        await _client().lookup(Indicator.ip("192.0.2.1"), now=NOW)


# ---------- caching (database) ----------


@pytest.mark.db
@respx.mock
async def test_second_lookup_is_served_from_cache(cache: IntelCache) -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(200, json=_rdap()))
    client = _client(cache)
    first = await client.lookup(DOMAIN, now=NOW)
    second = await client.lookup(DOMAIN, now=NOW + timedelta(hours=1))
    assert route.call_count == 1
    assert (first.cached, second.cached) == (False, True)
    assert second.data == first.data


@pytest.mark.db
@respx.mock
async def test_found_expires_after_seven_days(cache: IntelCache) -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(200, json=_rdap()))
    client = _client(cache)
    await client.lookup(DOMAIN, now=NOW)
    await client.lookup(DOMAIN, now=NOW + timedelta(days=6, hours=23))
    await client.lookup(DOMAIN, now=NOW + timedelta(days=7))
    assert route.call_count == 2


@pytest.mark.db
@respx.mock
async def test_not_found_is_cached_for_a_day(cache: IntelCache) -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(404))
    client = _client(cache)
    await client.lookup(DOMAIN, now=NOW)
    await client.lookup(DOMAIN, now=NOW + timedelta(hours=23))
    await client.lookup(DOMAIN, now=NOW + timedelta(days=1))
    assert route.call_count == 2


@pytest.mark.db
@respx.mock
async def test_failures_are_never_cached(cache: IntelCache) -> None:
    route = respx.get(URL).mock(
        side_effect=[httpx.Response(503), httpx.Response(503), httpx.Response(200, json=_rdap())]
    )
    client = _client(cache)
    with pytest.raises(IntelUnavailable):
        await client.lookup(DOMAIN, now=NOW)  # 2 attempts (max_retries=1), both 503
    r = await client.lookup(DOMAIN, now=NOW)  # must ask again, not return a cached failure
    assert r.status is LookupStatus.FOUND
    assert route.call_count == 3


@pytest.mark.live
async def test_live_lookup() -> None:
    async with make_rdap_http() as http:
        r = await RdapClient(http).lookup(Indicator.domain("example.com"))
    assert r.status is LookupStatus.FOUND
    assert r.data["registered"] is not None
