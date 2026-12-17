"""Tests for the VirusTotal client."""

import base64
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx

from phishtriage.intel.errors import IntelQuotaExceeded, IntelUnavailable
from phishtriage.intel.http import RateLimiter
from phishtriage.intel.models import Indicator, LookupStatus
from phishtriage.intel.virustotal import VT_BASE, VirusTotalClient, make_virustotal_http, vt_url_id

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
KEY = "virustotal-test-key"
HASH = "b" * 64
STATS = {"malicious": 12, "suspicious": 2, "harmless": 50, "undetected": 20, "timeout": 0}


async def _no_sleep(_s: float) -> None:
    return None


def _client(quota: Any = None) -> VirusTotalClient:
    fast = RateLimiter(1000, 1.0, sleep=_no_sleep)
    return VirusTotalClient(make_virustotal_http(KEY, quota, rate=fast, sleep=_no_sleep))


def _attrs(**extra: Any) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": STATS,
                "reputation": -37,
                "last_analysis_date": 1764504000,
                **extra,
            }
        }
    }


def test_url_id_is_unpadded_urlsafe_base64() -> None:
    url = "https://evil.xyz/a?b=1"
    assert vt_url_id(url) == base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    assert "=" not in vt_url_id(url)


@respx.mock
async def test_domain_summary() -> None:
    route = respx.get(f"{VT_BASE}/domains/evil.xyz").mock(
        return_value=httpx.Response(
            200,
            json=_attrs(
                creation_date=1764331200,
                categories={
                    "Forcepoint": "phishing",
                    "Sophos": "phishing",
                    "BitDefender": "malware",
                },
            ),
        )
    )
    r = await _client().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert r.status is LookupStatus.FOUND
    assert r.data == {
        "malicious": 12,
        "suspicious": 2,
        "harmless": 50,
        "undetected": 20,
        "reputation": -37,
        "last_analysis": "2025-11-30T12:00:00+00:00",
        "categories": ["phishing", "malware"],
        "created": "2025-11-28T12:00:00+00:00",
    }
    assert route.calls.last.request.headers["x-apikey"] == KEY


@respx.mock
async def test_url_uses_its_id_in_the_path() -> None:
    url = Indicator.url("https://evil.xyz/login")
    route = respx.get(f"{VT_BASE}/urls/{vt_url_id(url.value)}").mock(
        return_value=httpx.Response(200, json=_attrs(categories={"x": "phishing"}))
    )
    r = await _client().lookup(url, now=NOW)
    assert route.called
    assert "created" not in r.data  # domain-only field
    assert r.data["categories"] == ["phishing"]


@respx.mock
async def test_file_summary() -> None:
    respx.get(f"{VT_BASE}/files/{HASH}").mock(
        return_value=httpx.Response(
            200,
            json=_attrs(
                type_description="Win32 EXE",
                popular_threat_classification={"suggested_threat_label": "trojan.agenttesla/msil"},
            ),
        )
    )
    r = await _client().lookup(Indicator.sha256(HASH), now=NOW)
    assert (r.data["threat_label"], r.data["file_type"]) == ("trojan.agenttesla/msil", "Win32 EXE")
    assert "categories" not in r.data


@respx.mock
async def test_ip_path_and_not_found() -> None:
    respx.get(f"{VT_BASE}/ip_addresses/192.0.2.1").mock(return_value=httpx.Response(404))
    r = await _client().lookup(Indicator.ip("192.0.2.1"), now=NOW)
    assert (r.status, r.data) == (LookupStatus.NOT_FOUND, {})


@respx.mock
async def test_hostile_attributes_degrade_to_defaults() -> None:
    body = {
        "data": {
            "attributes": {
                "last_analysis_stats": "junk",
                "reputation": True,
                "last_analysis_date": 10**20,
                "categories": ["not", "a", "dict"],
            }
        }
    }
    respx.get(f"{VT_BASE}/domains/evil.xyz").mock(return_value=httpx.Response(200, json=body))
    r = await _client().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert (r.data["malicious"], r.data["reputation"], r.data["last_analysis"]) == (0, None, None)
    assert r.data["categories"] == []


@respx.mock
async def test_errors_do_not_leak_the_key() -> None:
    respx.get(f"{VT_BASE}/domains/evil.xyz").mock(return_value=httpx.Response(401))
    with pytest.raises(IntelUnavailable, match="virustotal: HTTP 401") as exc_info:
        await _client().lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert KEY not in str(exc_info.value)


@respx.mock
async def test_exhausted_quota_sends_nothing() -> None:
    class Spent:
        async def acquire(self) -> None:
            raise IntelQuotaExceeded("virustotal", "daily quota of 450 used")

    route = respx.get(f"{VT_BASE}/domains/evil.xyz").mock(
        return_value=httpx.Response(200, json=_attrs())
    )
    with pytest.raises(IntelQuotaExceeded):
        await _client(quota=Spent()).lookup(Indicator.domain("evil.xyz"), now=NOW)
    assert not route.called


@pytest.mark.live
async def test_live_virustotal() -> None:
    from pydantic import ValidationError

    from phishtriage.config import Settings

    try:
        key = Settings().virustotal_api_key  # type: ignore[call-arg]
    except ValidationError:
        key = None
    if key is None:
        pytest.skip("VIRUSTOTAL_API_KEY not set")
    async with make_virustotal_http(key.get_secret_value()) as http:
        r = await VirusTotalClient(http).lookup(Indicator.domain("example.com"))
    assert r.status is LookupStatus.FOUND
