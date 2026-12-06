"""Tests for check_links."""

import io
from email.message import EmailMessage
from urllib.parse import quote

import segno

from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.links import check_links
from phishtriage.checks.runner import DEFAULT_CHECKS
from phishtriage.parse import ParsedEmail, parse_email

SAFELINK = "https://nam12.safelinks.protection.outlook.com/?url={}&amp;data=1"


def _html(body: str) -> ParsedEmail:
    raw = (
        "From: a@example.com\r\nSubject: test\r\nMIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n<html><body>" + body + "</body></html>\r\n"
    )
    return parse_email(raw.encode())


def _text(body: str) -> ParsedEmail:
    return parse_email(f"From: a@example.com\r\nSubject: test\r\n\r\n{body}\r\n".encode())


def _codes(findings: list[Finding]) -> set[str]:
    return {f.code for f in findings}


def _one(findings: list[Finding], code: str) -> Finding:
    (f,) = [f for f in findings if f.code == code]
    return f


# ---------- clean ----------


def test_honest_links_have_no_findings() -> None:
    p = _html(
        '<a href="https://www.paypal.com/signin">Sign in to PayPal</a>'
        '<a href="https://www.paypal.com/help">paypal.com/help</a>'
        '<a href="https://help.paypal.com/">https://www.paypal.com</a>'
    )
    assert check_links(p) == []


def test_registered_as_a_default_check() -> None:
    assert check_links in DEFAULT_CHECKS


# ---------- anchor mismatch ----------


def test_anchor_mismatch() -> None:
    p = _html('<a href="https://evil.xyz/login">https://www.paypal.com/signin</a>')
    f = _one(check_links(p), "link.anchor_mismatch")
    assert f.severity is Severity.HIGH
    assert "paypal.com" in f.message
    assert "evil.xyz" in f.message
    assert f.refs == ("url:0",)


def test_anchor_without_a_domain_is_fine() -> None:
    p = _html('<a href="https://evil.xyz/">Click here</a><a href="https://b.xyz/">version 1.2</a>')
    assert "link.anchor_mismatch" not in _codes(check_links(p))


def test_anchor_compares_the_unwrapped_target() -> None:
    honest = SAFELINK.format(quote("https://www.paypal.com/x", safe=""))
    lying = SAFELINK.format(quote("https://evil.xyz/x", safe=""))
    ok = check_links(_html(f'<a href="{honest}">paypal.com</a>'))
    bad = check_links(_html(f'<a href="{lying}">paypal.com</a>'))
    assert "link.anchor_mismatch" not in _codes(ok)
    assert "link.anchor_mismatch" in _codes(bad)


# ---------- other rules ----------


def test_userinfo_trick() -> None:
    f = _one(check_links(_text("https://paypal.com@evil.xyz/verify")), "link.userinfo")
    assert f.severity is Severity.HIGH
    assert "evil.xyz" in f.message


def test_ip_host() -> None:
    assert (
        _one(check_links(_text("http://192.0.2.10/login")), "link.ip_host").severity
        is Severity.MEDIUM
    )


def test_form_in_email() -> None:
    p = _html('<form action="https://evil.xyz/collect"><input name="password"></form>')
    f = _one(check_links(p), "link.form")
    assert f.severity is Severity.HIGH
    assert "evil.xyz" in f.message


def test_meta_refresh() -> None:
    p = _html('<meta http-equiv="refresh" content="0; url=\'https://evil.xyz/r\'"><p>hi</p>')
    assert _one(check_links(p), "link.meta_refresh").severity is Severity.MEDIUM


def test_qr_code_link() -> None:
    buf = io.BytesIO()
    segno.make("https://evil.xyz/verify", error="m").save(buf, kind="png", scale=6, border=4)
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Subject"] = "scan"
    msg.set_content("Scan the code.")
    msg.add_attachment(buf.getvalue(), maintype="image", subtype="png", filename="qr.png")
    f = _one(check_links(parse_email(bytes(msg))), "link.qr_code")
    assert f.severity is Severity.MEDIUM


def test_shortener() -> None:
    assert (
        _one(check_links(_text("https://bit.ly/3abcXyz")), "link.shortener").severity
        is Severity.LOW
    )


def test_nonstandard_port() -> None:
    f = _one(check_links(_text("https://evil.xyz:8443/login")), "link.nonstandard_port")
    assert f.severity is Severity.LOW
    assert "8443" in f.message


def test_default_ports_are_not_flagged() -> None:
    assert "link.nonstandard_port" not in _codes(check_links(_text("https://a.xyz:443/x")))


def test_unresolved_proofpoint_link() -> None:
    p = _text("https://urldefense.com/v3/__https://evil.xyz/a*b__;Iw!!X$")
    assert _one(check_links(p), "link.wrapper_unresolved").severity is Severity.LOW


# ---------- grouping ----------


def test_same_code_and_host_are_grouped() -> None:
    p = _text("https://bit.ly/aaa https://bit.ly/bbb https://tinyurl.com/ccc")
    shorteners = [f for f in check_links(p) if f.code == "link.shortener"]
    assert sorted(f.refs for f in shorteners) == [("url:0", "url:1"), ("url:2",)]


def test_wrapped_links_become_one_info_finding() -> None:
    a = SAFELINK.format(quote("https://www.paypal.com/a", safe=""))
    b = SAFELINK.format(quote("https://docs.example.com/b", safe=""))
    p = _html(f'<a href="{a}">PayPal</a><a href="{b}">Docs</a>')
    f = _one(check_links(p), "link.wrapped")
    assert f.severity is Severity.INFO
    assert f.refs == ("url:0", "url:1")
    assert "2" in f.message
    assert "safelinks" in f.message
