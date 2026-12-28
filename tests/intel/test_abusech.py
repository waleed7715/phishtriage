"""Tests for the URLhaus, ThreatFox and MalwareBazaar clients."""

import json
from datetime import UTC, datetime

import httpx
import pytest
import respx
from pydantic import ValidationError

from phishtriage.config import Settings
from phishtriage.intel.abusech import (
    MALWAREBAZAAR_BASE,
    THREATFOX_BASE,
    URLHAUS_BASE,
    MalwareBazaarClient,
    ThreatFoxClient,
    UrlhausClient,
    make_abusech_http,
)
from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.models import Indicator, LookupStatus

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
KEY = "abusech-test-key"
HASH = "a" * 64

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


async def _no_sleep(_s: float) -> None:
    return None


def _urlhaus() -> UrlhausClient:
    return UrlhausClient(
        make_abusech_http("urlhaus", URLHAUS_BASE, KEY, sleep=_no_sleep, max_retries=0)
    )


def _threatfox() -> ThreatFoxClient:
    return ThreatFoxClient(
        make_abusech_http("threatfox", THREATFOX_BASE, KEY, sleep=_no_sleep, max_retries=0)
    )


def _bazaar() -> MalwareBazaarClient:
    return MalwareBazaarClient(
        make_abusech_http("malwarebazaar", MALWAREBAZAAR_BASE, KEY, sleep=_no_sleep, max_retries=0)
    )


# ---------- URLhaus ----------


@respx.mock
async def test_urlhaus_url_found() -> None:
    route = respx.post(f"{URLHAUS_BASE}/v1/url/").mock(
        return_value=httpx.Response(
            200,
            json={
                "query_status": "ok",
                "url_status": "online",
                "threat": "malware_download",
                "tags": ["exe", "AsyncRAT", "exe"],
                "date_added": "2026-11-28 10:00:00 UTC",
            },
        )
    )
    r = await _urlhaus().lookup(Indicator.url("https://evil.xyz/a"), now=NOW)
    assert r.status is LookupStatus.FOUND
    assert r.data == {
        "threat": "malware_download",
        "url_status": "online",
        "tags": ["exe", "AsyncRAT"],
        "date_added": "2026-11-28 10:00:00 UTC",
    }
    sent = route.calls.last.request
    assert sent.headers["auth-key"] == KEY
    assert b"url=https%3A%2F%2Fevil.xyz%2Fa" in sent.content


@respx.mock
async def test_urlhaus_host_summary() -> None:
    respx.post(f"{URLHAUS_BASE}/v1/host/").mock(
        return_value=httpx.Response(
            200,
            json={
                "query_status": "ok",
                "firstseen": "2026-11-20 08:00:00 UTC",
                "url_count": "3",
                "urls": [
                    {"url_status": "online", "threat": "malware_download", "tags": ["exe"]},
                    {"url_status": "offline", "threat": "malware_download", "tags": ["exe", "zip"]},
                    {"url_status": "online", "threat": None, "tags": None},
                    "junk",
                ],
            },
        )
    )
    r = await _urlhaus().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert r.data == {
        "url_count": 3,
        "online_count": 2,
        "threats": ["malware_download"],
        "tags": ["exe", "zip"],
        "firstseen": "2026-11-20 08:00:00 UTC",
    }


@respx.mock
async def test_urlhaus_no_results_is_not_found() -> None:
    respx.post(f"{URLHAUS_BASE}/v1/host/").mock(
        return_value=httpx.Response(200, json={"query_status": "no_results"})
    )
    r = await _urlhaus().lookup(Indicator.ip("192.0.2.1"), now=NOW)
    assert (r.status, r.data) == (LookupStatus.NOT_FOUND, {})


@pytest.mark.parametrize(
    ("response", "match"),
    [
        (
            httpx.Response(200, json={"query_status": "invalid_url"}),
            "unexpected query_status 'invalid_url'",
        ),
        (httpx.Response(401), "urlhaus: HTTP 401"),
        (httpx.Response(200, content=b"<html>"), "invalid response"),
    ],
)
@respx.mock
async def test_urlhaus_failures(response: httpx.Response, match: str) -> None:
    respx.post(f"{URLHAUS_BASE}/v1/url/").mock(return_value=response)
    with pytest.raises(IntelUnavailable, match=match) as exc_info:
        await _urlhaus().lookup(Indicator.url("https://evil.xyz/a"), now=NOW)
    assert KEY not in str(exc_info.value)


# ---------- ThreatFox ----------

TF_DATA = [
    {
        "ioc": "evil.xyz",
        "threat_type": "botnet_cc",
        "malware_printable": "AsyncRAT",
        "confidence_level": 75,
        "first_seen": "2026-11-25 09:00:00 UTC",
        "tags": ["asyncrat"],
    },
    {
        "ioc": "evil.xyz",
        "threat_type": "payload_delivery",
        "malware_printable": "Lumma Stealer",
        "confidence_level": 100,
        "first_seen": "2026-11-20 09:00:00 UTC",
        "tags": ["lumma", "asyncrat"],
    },
]


@respx.mock
async def test_threatfox_domain_found() -> None:
    route = respx.post(f"{THREATFOX_BASE}/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "ok", "data": TF_DATA})
    )
    r = await _threatfox().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert r.data == {
        "matches": 2,
        "malware": ["AsyncRAT", "Lumma Stealer"],
        "threat_types": ["botnet_cc", "payload_delivery"],
        "max_confidence": 100,
        "first_seen": "2026-11-20 09:00:00 UTC",
        "tags": ["asyncrat", "lumma"],
    }
    assert json.loads(route.calls.last.request.content) == {
        "query": "search_ioc",
        "search_term": "evil.xyz",
        "exact_match": True,
    }


@respx.mock
async def test_threatfox_ip_matches_only_that_ip() -> None:
    data = [
        {
            "ioc": "192.0.2.1:443",
            "threat_type": "botnet_cc",
            "malware_printable": "Remcos",
            "confidence_level": 50,
        },
        {
            "ioc": "192.0.2.10:80",
            "threat_type": "botnet_cc",
            "malware_printable": "Other",
            "confidence_level": 90,
        },
    ]
    route = respx.post(f"{THREATFOX_BASE}/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "ok", "data": data})
    )
    r = await _threatfox().lookup(Indicator.ip("192.0.2.1"), now=NOW)
    assert (r.data["matches"], r.data["malware"], r.data["max_confidence"]) == (1, ["Remcos"], 50)
    assert json.loads(route.calls.last.request.content)["exact_match"] is False


@respx.mock
async def test_threatfox_ip_with_only_other_ips_is_not_found() -> None:
    data = [{"ioc": "192.0.2.10:80", "malware_printable": "Other"}]
    respx.post(f"{THREATFOX_BASE}/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "ok", "data": data})
    )
    r = await _threatfox().lookup(Indicator.ip("192.0.2.1"), now=NOW)
    assert (r.status, r.data) == (LookupStatus.NOT_FOUND, {})


@respx.mock
async def test_threatfox_no_result_singular() -> None:
    respx.post(f"{THREATFOX_BASE}/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "no_result"})
    )
    assert (
        await _threatfox().lookup(Indicator.domain("clean.xyz"), now=NOW)
    ).status is LookupStatus.NOT_FOUND


@respx.mock
async def test_threatfox_hostile_fields_are_ignored() -> None:
    data = [
        {
            "ioc": "evil.xyz",
            "confidence_level": True,
            "malware_printable": "M" * 500,
            "tags": "not-a-list",
        }
    ]
    respx.post(f"{THREATFOX_BASE}/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "ok", "data": data})
    )
    r = await _threatfox().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert r.data["max_confidence"] is None  # a bool is not a confidence level
    assert len(r.data["malware"][0]) == 200
    assert r.data["tags"] == []


# ---------- MalwareBazaar ----------


@respx.mock
async def test_bazaar_found() -> None:
    route = respx.post(f"{MALWAREBAZAAR_BASE}/api/v1/").mock(
        return_value=httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": HASH,
                        "signature": "AgentTesla",
                        "file_type": "exe",
                        "first_seen": "2026-11-28 10:00:00",
                        "tags": ["AgentTesla", "exe"],
                        "delivery_method": "email_attachment",
                        "file_name": "invoice.exe",
                    }
                ],
            },
        )
    )
    r = await _bazaar().lookup(Indicator.sha256(HASH), now=NOW)
    assert r.data == {
        "signature": "AgentTesla",
        "file_type": "exe",
        "first_seen": "2026-11-28 10:00:00",
        "tags": ["AgentTesla", "exe"],
        "delivery_method": "email_attachment",
    }
    assert b"query=get_info" in route.calls.last.request.content


@respx.mock
async def test_bazaar_not_found_and_illegal() -> None:
    route = respx.post(f"{MALWAREBAZAAR_BASE}/api/v1/")
    route.mock(return_value=httpx.Response(200, json={"query_status": "hash_not_found"}))
    assert (
        await _bazaar().lookup(Indicator.sha256(HASH), now=NOW)
    ).status is LookupStatus.NOT_FOUND
    route.mock(return_value=httpx.Response(200, json={"query_status": "illegal_hash"}))
    with pytest.raises(IntelUnavailable, match="illegal_hash"):
        await _bazaar().lookup(Indicator.sha256(HASH), now=NOW)


async def test_bazaar_only_takes_hashes() -> None:
    with pytest.raises(ValueError, match="malwarebazaar supports sha256 lookups, not domain"):
        await _bazaar().lookup(Indicator.domain("evil.xyz"), now=NOW)


# ---------- live (run by hand: uv run pytest -m live) ----------


def _live_key() -> str:
    try:
        key = Settings().abusech_auth_key  # type: ignore[call-arg]
    except ValidationError:
        key = None
    if key is None:
        pytest.skip("ABUSECH_AUTH_KEY not set")
    return key.get_secret_value()


@pytest.mark.live
async def test_live_abusech_round_trip() -> None:
    key = _live_key()
    async with make_abusech_http("urlhaus", URLHAUS_BASE, key) as http:
        r = await UrlhausClient(http).lookup(Indicator.domain("example.com"))
    assert r.status in (LookupStatus.FOUND, LookupStatus.NOT_FOUND)


@pytest.mark.live
async def test_live_threatfox_round_trip() -> None:
    key = _live_key()
    async with make_abusech_http("threatfox", THREATFOX_BASE, key) as http:
        r = await ThreatFoxClient(http).lookup(Indicator.domain("example.com"))
    assert r.status in (LookupStatus.FOUND, LookupStatus.NOT_FOUND)


@pytest.mark.live
async def test_live_malwarebazaar_round_trip() -> None:
    key = _live_key()
    async with make_abusech_http("malwarebazaar", MALWAREBAZAAR_BASE, key) as http:
        r = await MalwareBazaarClient(http).lookup(Indicator.sha256(EICAR_SHA256))
    assert r.status in (LookupStatus.FOUND, LookupStatus.NOT_FOUND)


@respx.mock
async def test_threatfox_unsearchable_term_is_not_found() -> None:
    respx.post(url__startswith=THREATFOX_BASE).mock(
        return_value=httpx.Response(
            200,
            json={"query_status": "illegal_search_term", "data": "Your search term is not valid"},
        )
    )
    async with make_abusech_http("threatfox", THREATFOX_BASE, "k") as http:
        result = await ThreatFoxClient(http, None).lookup(Indicator.domain("t.co"))
    assert result.status is LookupStatus.NOT_FOUND
    assert result.data == {"unsearchable": True}
