"""Tests for brand lookalike detection."""

import pytest

from phishtriage.checks.baseline import Verdict, baseline_verdict
from phishtriage.checks.brands import BRANDS
from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.lookalike import _one_edit_apart, _skeleton, check_lookalike
from phishtriage.checks.runner import DEFAULT_CHECKS, run_checks
from phishtriage.parse import ParsedEmail, parse_email
from phishtriage.parse.domains import domain_info


def _parsed(
    from_addr: str = "alice@example.com", *links: str, reply_to: str | None = None
) -> ParsedEmail:
    lines = [f"From: {from_addr}"]
    if reply_to:
        lines.append(f"Reply-To: {reply_to}")
    body = " ".join(links) or "hello"
    raw = "\r\n".join(lines) + "\r\nSubject: test\r\n\r\n" + body + "\r\n"
    return parse_email(raw.encode())


def _codes(findings: list[Finding]) -> list[str]:
    return [f.code for f in findings]


# ---------- brand data ----------


def test_brand_domains_are_registrable_and_keywords_are_lowercase() -> None:
    for brand in BRANDS:
        for domain in brand.domains:
            assert domain_info(domain).registrable == domain, domain
        for keyword in brand.keywords:
            assert keyword == keyword.lower()
            assert len(keyword) >= 3


# ---------- helpers ----------


@pytest.mark.parametrize(
    ("fake", "real"),
    [
        ("paypa1", "paypal"),
        ("rnicrosoft", "microsoft"),
        ("googie", "google"),
        ("app1e", "apple"),
        ("p\u0430ypal", "paypal"),  # Cyrillic a
        ("g\u043e\u043egle", "google"),  # Cyrillic o o
        ("pay-pal", "paypal"),
    ],
)
def test__skeleton_matches_lookalikes(fake: str, real: str) -> None:
    assert _skeleton(fake) == _skeleton(real)


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("paypal", "paypall", True),  # insertion
        ("paypal", "paypl", True),  # deletion
        ("paypal", "paypai", True),  # substitution
        ("paypal", "pyapal", True),  # adjacent swap
        ("paypal", "paypal", False),  # identical
        ("paypal", "pavpai", False),  # two edits
        ("paypal", "lapyap", False),  # far apart
        ("google", "goggle", True),
        ("abc", "abcde", False),
    ],
)
def test__one_edit_apart(a: str, b: str, expected: bool) -> None:
    assert _one_edit_apart(a, b) is expected
    assert _one_edit_apart(b, a) is expected  # symmetric


# ---------- legitimate ----------


def test_real_brand_domains_are_not_flagged() -> None:
    p = _parsed(
        "PayPal <service@paypal.com>",
        "https://www.paypal.com/signin",
        "https://login.microsoftonline.com/x",
        "https://groups.google.com/g",
    )
    assert check_lookalike(p) == []


@pytest.mark.parametrize(
    "url",
    [
        "https://www.startups.com/",  # contains 'ups' only inside a word
        "https://apply.co/jobs",  # one edit from 'apple', but apple is short
        "https://www.lifestyle.com/",  # 'live' is not a keyword
        "https://192.0.2.10/login",  # IP host
    ],
)
def test_ordinary_domains_are_not_flagged(url: str) -> None:
    assert check_lookalike(_parsed("a@example.com", url)) == []


# ---------- lookalikes ----------


def test_typosquat_sender() -> None:
    findings = check_lookalike(_parsed("PayPal <service@paypa1.com>"))
    (f,) = [f for f in findings if f.code == "lookalike.typosquat"]
    assert f.severity is Severity.HIGH
    assert "PayPal" in f.message
    assert "paypa1.com" in f.message
    assert f.refs == ("header:from",)
    # The display name is a separate deception, reported separately
    assert "lookalike.display_name_brand" in {x.code for x in findings}


@pytest.mark.parametrize(
    "url", ["https://rnicrosoft.com/login", "https://paypall.com/", "https://gooogle.com/"]
)
def test_typosquat_links(url: str) -> None:
    (f,) = check_lookalike(_parsed("a@example.com", url))
    assert f.code == "lookalike.typosquat"
    assert f.refs == ("url:0",)


def test_homograph() -> None:
    (f,) = check_lookalike(_parsed("a@example.com", "https://xn--pypal-4ve.com/login"))
    assert f.code == "lookalike.homograph"
    assert f.severity is Severity.HIGH


def test_brand_in_subdomain() -> None:
    (f,) = check_lookalike(_parsed("a@example.com", "https://paypal.com.secure-login.xyz/x"))
    assert f.code == "lookalike.brand_in_subdomain"
    assert f.severity is Severity.HIGH


def test_brand_in_domain() -> None:
    (f,) = check_lookalike(_parsed("a@example.com", "https://paypal-account-verify.com/"))
    assert f.code == "lookalike.brand_in_domain"
    assert f.severity is Severity.MEDIUM


def test_brand_keyword_with_lookalike_characters_in_domain() -> None:
    (f,) = check_lookalike(_parsed("a@example.com", "https://rnicrosoft-login.com/"))
    assert f.code == "lookalike.brand_in_domain"


def test_reply_to_lookalike() -> None:
    (f,) = check_lookalike(_parsed("a@example.com", reply_to="billing@docusiqn.com"))
    assert f.code == "lookalike.typosquat"
    assert f.refs == ("header:reply-to",)


def test_one_finding_per_host_with_all_refs() -> None:
    p = _parsed("a@example.com", "https://paypa1.com/a", "https://paypa1.com/b")
    (f,) = check_lookalike(p)
    assert f.refs == ("url:0", "url:1")


def test_sender_and_link_on_the_same_host_share_a_finding() -> None:
    (f,) = check_lookalike(_parsed("service@paypa1.com", "https://paypa1.com/login"))
    assert f.refs == ("header:from", "url:0")


def test_registered_as_a_default_check() -> None:
    assert check_lookalike in DEFAULT_CHECKS


CAMPAIGN = (
    "https://www.hotmail.com-pt-br784044166contapremium@"
    "dete1-489991573399.southamerica-east1.run.app"
)


def _userinfo_findings(url: str) -> list[Finding]:
    return [
        f
        for f in check_lookalike(_parsed("a@example.com", url))
        if f.code == "lookalike.brand_in_userinfo"
    ]


def test_brand_domain_before_the_at_sign() -> None:
    (f,) = _userinfo_findings(CAMPAIGN)
    assert f.severity is Severity.HIGH
    assert "Microsoft" in f.message
    assert "run.app" in f.message
    assert "784044166" not in f.message  # never echo the userinfo text
    assert f.refs == ("url:0",)


def test_brand_domain_with_country_suffix() -> None:
    (f,) = _userinfo_findings("https://www.google.com.br-ptbr110929622@evil.xyz/desenrola/")
    assert "Google" in f.message


@pytest.mark.parametrize(
    "url",
    [
        "https://user@www.paypal.com/account",  # userinfo names no brand
        "https://paypal.com@www.paypal.com/x",  # real host is the brand itself
        "https://nothotmail.com-x@evil.xyz/",  # brand domain only inside a longer word
        "https://evil.xyz/hotmail.com/login",  # brand in the path, no userinfo at all
    ],
)
def test_no_userinfo_disguise(url: str) -> None:
    assert _userinfo_findings(url) == []


def test_campaign_link_is_now_malicious() -> None:
    result = baseline_verdict(run_checks(_parsed("a@example.com", CAMPAIGN)))
    assert result.verdict is Verdict.MALICIOUS
