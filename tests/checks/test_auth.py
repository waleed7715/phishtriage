"""Tests for check_auth: server verdicts (trusted header only) and identity mismatches."""

from phishtriage.checks.auth import check_auth
from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.runner import DEFAULT_CHECKS, run_checks
from phishtriage.parse import ParsedEmail, parse_email

PASS_ALL = (
    b"Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=paypal.com; "
    b"dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com"
)


def _parsed(*header_lines: bytes) -> ParsedEmail:
    raw = b"\r\n".join(header_lines) + b"\r\nSubject: test\r\n\r\nbody\r\n"
    return parse_email(raw)


def _codes(findings: list[Finding]) -> set[str]:
    return {f.code for f in findings}


def _one(findings: list[Finding], code: str) -> Finding:
    (f,) = [f for f in findings if f.code == code]
    return f


# ---------- clean ----------


def test_clean_email_has_no_findings() -> None:
    p = _parsed(PASS_ALL, b"From: PayPal <service@paypal.com>", b"Reply-To: help@mail.paypal.com")
    assert check_auth(p) == []


def test_registered_as_a_default_check() -> None:
    assert check_auth in DEFAULT_CHECKS
    p = _parsed(b"From: a@example.com")
    assert [f.code for f in run_checks(p)] == ["auth.no_results"]


# ---------- server verdicts ----------


def test_dmarc_fail() -> None:
    p = _parsed(
        b"Authentication-Results: mx.example.com; dmarc=fail header.from=paypal.com",
        b"From: PayPal <service@paypal.com>",
    )
    f = _one(check_auth(p), "auth.dmarc_fail")
    assert f.severity is Severity.HIGH
    assert "paypal.com" in f.message
    assert f.refs == ("header:authentication-results",)


def test_spf_fail_and_softfail() -> None:
    hard = _parsed(
        b"Authentication-Results: mx.test; spf=fail smtp.mailfrom=evil.test", b"From: a@a.test"
    )
    soft = _parsed(
        b"Authentication-Results: mx.test; spf=softfail smtp.mailfrom=evil.test", b"From: a@a.test"
    )
    assert _one(check_auth(hard), "auth.spf_fail").severity is Severity.MEDIUM
    assert "evil.test" in _one(check_auth(hard), "auth.spf_fail").message
    assert _one(check_auth(soft), "auth.spf_softfail").severity is Severity.LOW


def test_dkim_fail_only_without_any_pass() -> None:
    failed = _parsed(
        b"Authentication-Results: mx.test; dkim=fail header.d=a.test", b"From: a@a.test"
    )
    rescued = _parsed(
        b"Authentication-Results: mx.test; dkim=fail header.d=x.test; dkim=pass header.d=a.test",
        b"From: a@a.test",
    )
    assert "auth.dkim_fail" in _codes(check_auth(failed))
    assert "auth.dkim_fail" not in _codes(check_auth(rescued))


def test_microsoft_compauth_fail() -> None:
    p = _parsed(
        b"Authentication-Results: spf=fail (sender IP is 203.0.113.7) smtp.mailfrom=evil.test; "
        b"dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine "
        b"header.from=paypal.com;compauth=fail reason=000",
        b"From: PayPal <service@paypal.com>",
    )
    codes = _codes(check_auth(p))
    assert {"auth.compauth_fail", "auth.dmarc_fail", "auth.spf_fail"} <= codes


def test_neutral_results_are_not_findings() -> None:
    p = _parsed(
        b"Authentication-Results: mx.test; spf=none; dkim=none; dmarc=none; spf=temperror",
        b"From: a@example.com",
    )
    assert check_auth(p) == []


def test_no_authentication_results() -> None:
    f = _one(check_auth(_parsed(b"From: a@a.test")), "auth.no_results")
    assert f.severity is Severity.INFO


# ---------- trust: only the topmost header counts ----------


def test_forged_pass_lower_down_does_not_hide_a_fail() -> None:
    p = _parsed(
        b"Authentication-Results: mx.example.com; dmarc=fail header.from=paypal.com",
        b"Authentication-Results: mx.example.com; dmarc=pass header.from=paypal.com",
        b"From: service@paypal.com",
    )
    assert "auth.dmarc_fail" in _codes(check_auth(p))


def test_forged_fail_lower_down_is_ignored() -> None:
    p = _parsed(
        b"Authentication-Results: mx.example.com; dmarc=pass header.from=a.test",
        b"Authentication-Results: mx.attacker.test; dmarc=fail header.from=a.test",
        b"From: a@a.test",
    )
    assert "auth.dmarc_fail" not in _codes(check_auth(p))


def test_empty_top_header_does_not_fall_through_to_a_forged_one() -> None:
    p = _parsed(
        b"Authentication-Results: mx.example.com; none",
        b"Authentication-Results: mx.attacker.test; dmarc=fail header.from=a.test",
        b"From: a@a.test",
    )
    codes = _codes(check_auth(p))
    assert "auth.dmarc_fail" not in codes
    assert "auth.no_results" not in codes  # the header exists; it just has no verdicts


# ---------- identity mismatches ----------


def test_reply_to_on_another_domain() -> None:
    p = _parsed(PASS_ALL, b"From: CEO <ceo@example.com>", b"Reply-To: ceo.private@evil.test")
    f = _one(check_auth(p), "auth.reply_to_mismatch")
    assert f.severity is Severity.MEDIUM
    assert "evil.test" in f.message
    assert "example.com" in f.message
    assert set(f.refs) == {"header:reply-to", "header:from"}


def test_subdomains_of_the_same_registrable_domain_match() -> None:
    p = _parsed(PASS_ALL, b"From: a@shop.evil.co.uk", b"Reply-To: b@mail.evil.co.uk")
    assert "auth.reply_to_mismatch" not in _codes(check_auth(p))


def test_sender_mismatch() -> None:
    p = _parsed(PASS_ALL, b"From: a@paypal.com", b"Sender: bulk@mailer.test")
    assert _one(check_auth(p), "auth.sender_mismatch").severity is Severity.LOW


def test_return_path_mismatch_and_null_sender() -> None:
    other = _parsed(PASS_ALL, b"Return-Path: <bounce@esp.test>", b"From: a@paypal.com")
    null = _parsed(PASS_ALL, b"Return-Path: <>", b"From: a@paypal.com")
    assert _one(check_auth(other), "auth.return_path_mismatch").severity is Severity.LOW
    assert "auth.return_path_mismatch" not in _codes(check_auth(null))


def test_display_name_with_a_foreign_address() -> None:
    p = _parsed(PASS_ALL, b'From: "support@paypal.com" <x@evil.test>')
    f = _one(check_auth(p), "auth.display_name_address")
    assert f.severity is Severity.HIGH
    assert "paypal.com" in f.message
    assert f.refs == ("header:from",)


def test_display_name_with_its_own_address_is_fine() -> None:
    p = _parsed(PASS_ALL, b'From: "alice@example.com" <alice@example.com>')
    assert "auth.display_name_address" not in _codes(check_auth(p))


def test_no_from_address_skips_mismatch_checks() -> None:
    p = _parsed(PASS_ALL, b"Reply-To: x@evil.test", b"Date: Mon, 02 Nov 2026 10:00:00 +0000")
    assert "auth.reply_to_mismatch" not in _codes(check_auth(p))
