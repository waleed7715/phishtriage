"""Tests for display-name brand impersonation and invalid sender domains."""

import pytest

from phishtriage.checks.auth import check_auth
from phishtriage.checks.baseline import Verdict, baseline_verdict
from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.lookalike import check_lookalike
from phishtriage.checks.runner import run_checks
from phishtriage.parse import ParsedEmail, parse_email


def _from(header: bytes) -> ParsedEmail:
    return parse_email(b"From: " + header + b"\r\nSubject: test\r\n\r\nbody\r\n")


def _codes(findings: list[Finding]) -> set[str]:
    return {f.code for f in findings}


def _one(findings: list[Finding], code: str) -> Finding:
    (f,) = [f for f in findings if f.code == code]
    return f


def test_homograph_in_display_name() -> None:
    # "MetaMask-Team" with Cyrillic e and a, as seen in sample-10001
    p = _from(b"=?utf-8?B?TdC1dNCwTdCwc2stVGVhbQ==?= <no-reply@wellnessliving.com>")
    f = _one(check_lookalike(p), "lookalike.display_name_homograph")
    assert f.severity is Severity.HIGH
    assert "MetaMask" in f.message
    assert "wellnessliving.com" in f.message
    assert f.refs == ("header:from",)


def test_brand_in_display_name() -> None:
    f = _one(
        check_lookalike(_from(b"OKX Extension <monitor@handpay.com.cn>")),
        "lookalike.display_name_brand",
    )
    assert f.severity is Severity.MEDIUM
    assert "OKX" in f.message


@pytest.mark.parametrize(
    "header",
    [
        b"Visa <alerts@visa.com>",  # the real brand
        b"Visa Alerts <alerts@email.visa.com>",  # a subdomain of the real brand
        b"Visage Studio <hello@example.com>",  # 'visa' only inside a longer word
        b"Alice Lindqvist <alice@example.com>",
        b"PayPal Investor Relations <ir@paypal.com>",
    ],
)
def test_no_display_name_impersonation(header: bytes) -> None:
    codes = _codes(check_lookalike(_from(header)))
    assert not {"lookalike.display_name_brand", "lookalike.display_name_homograph"} & codes


def test_display_name_is_never_quoted() -> None:
    f = _one(
        check_lookalike(_from(b"Ledger Security Desk <x@evil.xyz>")), "lookalike.display_name_brand"
    )
    assert "Security Desk" not in f.message


def test_invalid_sender_domain() -> None:
    p = _from(b"Visa <nao-responder-Visa701035750@promocoes701035750>")
    f = _one(check_auth(p), "auth.invalid_sender_domain")
    assert f.severity is Severity.MEDIUM
    assert "promocoes701035750" in f.message


def test_valid_sender_domain_is_fine() -> None:
    assert "auth.invalid_sender_domain" not in _codes(check_auth(_from(b"a@example.com")))


def test_fake_visa_sender_is_now_suspicious() -> None:
    # sample-100's shape: brand display name + a domain with no TLD
    p = _from(b"Visa <nao-responder-Visa701035750@promocoes701035750>")
    assert baseline_verdict(run_checks(p)).verdict is Verdict.SUSPICIOUS
