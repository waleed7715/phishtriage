"""Tests for indicator collection and intel findings (no network, no database)."""

from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from typing import Any

import pytest

from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.intel import intel_findings, reference_time
from phishtriage.intel.errors import IntelQuotaExceeded, IntelUnavailable
from phishtriage.intel.indicators import IndicatorRefs, collect_indicators
from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus
from phishtriage.parse import ParsedEmail, parse_email

SENT = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
HASH = "c" * 64


def _email(
    body: str = "hello",
    date: str | None = "Tue, 01 Dec 2026 12:00:00 +0000",
    attach: bytes | None = None,
) -> ParsedEmail:
    msg = EmailMessage()
    msg["From"] = "Billing <billing@mail.evil.xyz>"
    msg["Reply-To"] = "collect@evil.xyz"
    msg["Subject"] = "invoice"
    if date:
        msg["Date"] = date
    msg.set_content(body)
    if attach is not None:
        msg.add_attachment(
            attach, maintype="application", subtype="octet-stream", filename="inv.bin"
        )
    return parse_email(bytes(msg))


def _result(
    source: str, indicator: Indicator, status: LookupStatus = LookupStatus.FOUND, **data: Any
) -> IntelResult:
    return IntelResult(source, indicator, status, dict(data), NOW)


def _item(indicator: Indicator, *refs: str) -> IndicatorRefs:
    return IndicatorRefs(indicator, refs, frozenset({"link"}))


def _one(findings: list[Finding], code: str) -> Finding:
    (f,) = [f for f in findings if f.code == code]
    return f


# ---------- collect_indicators ----------


def test_collects_and_merges_indicators() -> None:
    items = collect_indicators(_email("Pay at https://pay.evil.xyz/x and http://192.0.2.7/y"))
    by = {i.indicator: i for i in items}
    evil = by[Indicator.domain("evil.xyz")]
    assert evil.refs == ("header:from", "header:reply-to", "url:0")  # one entry, three places
    assert evil.roles == frozenset({"sender", "reply_to", "link"})
    assert by[Indicator.url("https://pay.evil.xyz/x")].refs == ("url:0",)
    assert by[Indicator.ip("192.0.2.7")].refs == ("url:1",)
    assert not [
        i
        for i in items
        if i.indicator.kind is IndicatorKind.DOMAIN and i.indicator.value == "192.0.2.7"
    ]


def test_attachment_hash_is_collected() -> None:
    items = collect_indicators(_email(attach=b"MZ" + b"\x00" * 64))
    (item,) = [i for i in items if i.indicator.kind is IndicatorKind.SHA256]
    assert item.refs == ("attachment:0",)
    assert item.roles == frozenset({"attachment"})


def test_order_is_first_seen() -> None:
    items = collect_indicators(_email("https://b.xyz/ https://a.xyz/"))
    domains = [i.indicator.value for i in items if i.indicator.kind is IndicatorKind.DOMAIN]
    assert domains == ["evil.xyz", "b.xyz", "a.xyz"]


def test_caps_per_kind() -> None:
    body = " ".join(f"https://site{i}.xyz/" for i in range(10))
    items = collect_indicators(_email(body), max_per_kind=3)
    for kind in IndicatorKind:
        assert sum(i.indicator.kind is kind for i in items) <= 3


def test_unusable_hosts_are_skipped() -> None:
    items = collect_indicators(_email("https://my_host.xyz/ https://localhost/"))
    assert all(i.indicator.value not in ("my_host.xyz", "localhost") for i in items)


# ---------- reference_time ----------


def test_reference_time_uses_the_email_date() -> None:
    assert reference_time(_email(), NOW) == SENT


@pytest.mark.parametrize("date", [None, "Wed, 01 Dec 2027 12:00:00 +0000"])
def test_reference_time_falls_back_to_now(date: str | None) -> None:
    assert reference_time(_email(date=date), NOW) == NOW


# ---------- intel_findings ----------

DOMAIN = Indicator.domain("evil.xyz")
URL = Indicator.url("https://pay.evil.xyz/login?x=1")


@pytest.mark.parametrize(
    ("days", "severity"),
    [(0, Severity.HIGH), (7, Severity.HIGH), (8, Severity.MEDIUM), (30, Severity.MEDIUM)],
)
def test_new_domain(days: int, severity: Severity) -> None:
    registered = (SENT - timedelta(days=days)).isoformat()
    f = _one(
        intel_findings(
            [_item(DOMAIN, "header:from")],
            [_result("rdap", DOMAIN, registered=registered)],
            [],
            SENT,
        ),
        "intel.domain_new",
    )
    assert f.severity is severity
    assert f.refs == ("header:from",)
    assert f"{days} day" in f.message


@pytest.mark.parametrize(
    "registered",
    [
        None,
        "garbage",
        (SENT - timedelta(days=31)).isoformat(),
        (SENT + timedelta(days=5)).isoformat(),
    ],
)
def test_domain_age_not_reported(registered: str | None) -> None:
    assert (
        intel_findings(
            [_item(DOMAIN, "url:0")], [_result("rdap", DOMAIN, registered=registered)], [], SENT
        )
        == []
    )


def test_unregistered_domain() -> None:
    f = _one(
        intel_findings(
            [_item(DOMAIN, "url:0")], [_result("rdap", DOMAIN, LookupStatus.NOT_FOUND)], [], SENT
        ),
        "intel.domain_unregistered",
    )
    assert f.severity is Severity.MEDIUM


def test_urlhaus_and_threatfox_show_host_not_path() -> None:
    results = [
        _result("urlhaus", URL, threat="malware_download"),
        _result("threatfox", URL, malware=["AsyncRAT", "Lumma Stealer", "Remcos", "Fourth"]),
    ]
    findings = intel_findings([_item(URL, "url:2")], results, [], SENT)
    urlhaus = _one(findings, "intel.urlhaus_listed")
    threatfox = _one(findings, "intel.threatfox_listed")
    assert (urlhaus.severity, threatfox.severity) == (Severity.HIGH, Severity.HIGH)
    assert "pay.evil.xyz" in urlhaus.message
    assert "login" not in urlhaus.message
    assert "malware_download" in urlhaus.message
    assert "AsyncRAT, Lumma Stealer, Remcos" in threatfox.message
    assert "Fourth" not in threatfox.message


def test_known_malware_is_critical() -> None:
    sha = Indicator.sha256(HASH)
    f = _one(
        intel_findings(
            [_item(sha, "attachment:0")],
            [_result("malwarebazaar", sha, signature="AgentTesla")],
            [],
            SENT,
        ),
        "intel.known_malware",
    )
    assert f.severity is Severity.CRITICAL
    assert "AgentTesla" in f.message


@pytest.mark.parametrize(
    ("malicious", "code"),
    [(0, None), (1, "intel.vt_flagged"), (2, "intel.vt_flagged"), (3, "intel.vt_malicious")],
)
def test_virustotal_thresholds(malicious: int, code: str | None) -> None:
    findings = intel_findings(
        [_item(DOMAIN, "url:0")], [_result("virustotal", DOMAIN, malicious=malicious)], [], SENT
    )
    assert [f.code for f in findings] == ([code] if code else [])


def test_not_found_is_not_evidence_except_for_rdap() -> None:
    results = [
        _result(s, URL, LookupStatus.NOT_FOUND) for s in ("urlhaus", "threatfox", "virustotal")
    ]
    assert intel_findings([_item(URL, "url:0")], results, [], SENT) == []


def test_failures_become_one_info_finding_per_source() -> None:
    errors = [
        IntelUnavailable("urlhaus", "HTTP 503 after 4 attempts"),
        IntelUnavailable("urlhaus", "ConnectTimeout after 4 attempts"),
        IntelQuotaExceeded("virustotal", "daily quota of 450 used"),
    ]
    findings = intel_findings([], [], errors, SENT)
    assert sorted((f.code, f.severity, f.message) for f in findings) == [
        ("intel.lookup_failed", Severity.INFO, "1 virustotal lookup(s) failed"),
        ("intel.lookup_failed", Severity.INFO, "2 urlhaus lookup(s) failed"),
    ]
