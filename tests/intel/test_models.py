"""Tests for Indicator normalization and IntelResult."""

import dataclasses
from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus

HASH = "a" * 64


def test_domain_is_normalized() -> None:
    i = Indicator.domain("  Example.COM. ")
    assert (i.kind, i.value) == (IndicatorKind.DOMAIN, "example.com")


def test_url_uses_phase1_normalization() -> None:
    assert Indicator.url("HTTPS://Evil.TEST:443/Login").value == "https://evil.test/Login"


def test_ip_is_compressed() -> None:
    assert Indicator.ip(" 2001:DB8:0::1 ").value == "2001:db8::1"


def test_sha256_is_lowercased() -> None:
    assert Indicator.sha256(HASH.upper()).value == HASH


@pytest.mark.parametrize(
    ("factory", "value", "kind"),
    [
        (Indicator.domain, "no spaces allowed.com x", "domain"),
        (Indicator.domain, "localhost", "domain"),
        (Indicator.url, "javascript:alert(1)", "url"),
        (Indicator.ip, "999.1.1.1", "ip"),
        (Indicator.sha256, "abc", "sha256"),
        (Indicator.sha256, "g" * 64, "sha256"),
    ],
)
def test_invalid_values_are_rejected(
    factory: Callable[[str], Indicator], value: str, kind: str
) -> None:
    with pytest.raises(ValueError, match=kind):
        factory(value)


def test_direct_construction_requires_normalized_values() -> None:
    with pytest.raises(ValueError, match="domain"):
        Indicator(IndicatorKind.DOMAIN, "Example.COM")
    assert Indicator(IndicatorKind.DOMAIN, "example.com") == Indicator.domain("EXAMPLE.com")


def test_indicators_are_frozen_and_hashable() -> None:
    i = Indicator.domain("example.com")
    assert {i, Indicator.domain("Example.com")} == {i}
    with pytest.raises(dataclasses.FrozenInstanceError):
        i.value = "x"  # type: ignore[misc]


def test_result_defaults_to_not_cached() -> None:
    r = IntelResult("rdap", Indicator.domain("a.com"), LookupStatus.FOUND, {}, datetime.now(UTC))
    assert r.cached is False
