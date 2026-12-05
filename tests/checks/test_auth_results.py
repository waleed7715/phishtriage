"""Tests for parse_auth_results (RFC 8601 Authentication-Results parsing)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from phishtriage.checks.auth_results import AuthResult, parse_auth_results

GMAIL = (
    "mx.google.com; dkim=pass header.i=@paypal.com header.s=pp-dkim1 header.b=AbC; "
    "spf=pass (google.com: domain of service@paypal.com designates 1.2.3.4 as permitted sender) "
    "smtp.mailfrom=service@paypal.com; "
    "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=paypal.com"
)
MICROSOFT = (
    "spf=fail (sender IP is 203.0.113.7) smtp.mailfrom=evil.test; dkim=none (message not "
    "signed) header.d=none;dmarc=fail action=quarantine header.from=paypal.com;compauth=fail "
    "reason=000"
)


def _by_method(results: tuple[AuthResult, ...]) -> dict[str, AuthResult]:
    return {r.method: r for r in results}


def test_gmail_header() -> None:
    results = parse_auth_results([GMAIL])
    assert [r.method for r in results] == ["dkim", "spf", "dmarc"]
    by = _by_method(results)
    assert all(r.authserv_id == "mx.google.com" for r in results)
    assert all(r.result == "pass" for r in results)
    assert by["dkim"].prop("header.i") == "@paypal.com"
    assert by["dkim"].prop("header.b") == "abc"
    assert by["spf"].prop("smtp.mailfrom") == "service@paypal.com"
    assert by["dmarc"].prop("header.from") == "paypal.com"
    assert by["dmarc"].instance is None


def test_microsoft_header_without_authserv_id() -> None:
    results = parse_auth_results([MICROSOFT])
    by = _by_method(results)
    assert set(by) == {"spf", "dkim", "dmarc", "compauth"}
    assert all(r.authserv_id == "" for r in results)
    assert by["spf"].result == "fail"
    assert by["dmarc"].result == "fail"
    assert by["dmarc"].prop("header.from") == "paypal.com"
    assert by["dmarc"].prop("action") is None  # not a dotted property
    assert by["compauth"].result == "fail"


def test_none_means_no_results() -> None:
    assert parse_auth_results(["mx.example.com; none"]) == ()


def test_version_after_authserv_id_is_ignored() -> None:
    (r,) = parse_auth_results(["mx.example.com 1; spf=pass smtp.mailfrom=a.test"])
    assert r.authserv_id == "mx.example.com"
    assert r.method == "spf"


def test_method_version_is_accepted() -> None:
    (r,) = parse_auth_results(["mx.example.com; dkim/1=pass header.d=a.test"])
    assert (r.method, r.result) == ("dkim", "pass")


def test_everything_is_lowercased() -> None:
    (r,) = parse_auth_results(["MX.Example.COM; SPF=Pass smtp.MailFrom=A.TEST"])
    assert (r.authserv_id, r.method, r.result) == ("mx.example.com", "spf", "pass")
    assert r.prop("smtp.mailfrom") == "a.test"


def test_semicolons_inside_nested_comments_do_not_split() -> None:
    value = "mx.test; spf=pass (comment (nested; with semicolon)) smtp.mailfrom=a.test; dkim=fail"
    results = parse_auth_results([value])
    assert [(r.method, r.result) for r in results] == [("spf", "pass"), ("dkim", "fail")]
    assert results[0].prop("smtp.mailfrom") == "a.test"


def test_quoted_property_value() -> None:
    (r,) = parse_auth_results(['mx.test; dkim=pass header.d="A.test"'])
    assert r.prop("header.d") == "a.test"


def test_missing_property_is_none() -> None:
    (r,) = parse_auth_results(["mx.test; spf=pass"])
    assert r.prop("smtp.mailfrom") is None


def test_header_index_follows_header_order() -> None:
    results = parse_auth_results(["mx.inner.test; spf=pass", "mx.forged.test; dmarc=pass"])
    assert [(r.header_index, r.authserv_id) for r in results] == [
        (0, "mx.inner.test"),
        (1, "mx.forged.test"),
    ]


def test_arc_instance() -> None:
    (r,) = parse_auth_results(["i=1; mx.google.com; dkim=pass header.d=a.test"])
    assert r.instance == 1
    assert r.authserv_id == "mx.google.com"
    assert r.method == "dkim"


@pytest.mark.parametrize(
    "value", ["", "garbage without structure", "mx.test; =pass; spf=; dkim", ";;;", "(((("]
)
def test_malformed_input_yields_nothing(value: str) -> None:
    assert parse_auth_results([value]) == ()


def test_results_are_capped() -> None:
    value = "mx.test; " + "; ".join("spf=pass" for _ in range(60))
    assert len(parse_auth_results([value])) == 50


@settings(max_examples=500)
@given(st.lists(st.text(max_size=300), max_size=5))
def test_never_raises(values: list[str]) -> None:
    for r in parse_auth_results(values):
        assert r.method == r.method.lower()
        assert r.result == r.result.lower()
