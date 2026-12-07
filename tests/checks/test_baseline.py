"""Tests for the rules-only baseline verdict."""

from email.message import EmailMessage

from phishtriage.checks import run_checks
from phishtriage.checks.baseline import BaselineVerdict, Verdict, baseline_verdict
from phishtriage.checks.findings import Finding, Severity
from phishtriage.parse import parse_email


def _f(code: str, severity: Severity, fid: str) -> Finding:
    return Finding(code=code, severity=severity, message="m", id=fid)


# ---------- scoring ----------


def test_no_findings_is_benign() -> None:
    result = baseline_verdict([])
    assert isinstance(result, BaselineVerdict)
    assert result == BaselineVerdict(Verdict.BENIGN, 0, (), ())


def test_verdict_is_a_plain_string() -> None:
    assert Verdict.MALICIOUS.value == "malicious"


def test_info_findings_score_nothing() -> None:
    result = baseline_verdict(
        [_f("hidden.text", Severity.INFO, "F1"), _f("link.wrapped", Severity.INFO, "F2")]
    )
    assert (result.verdict, result.score, result.reasons) == (Verdict.BENIGN, 0, ())


def test_low_findings_stay_benign() -> None:
    result = baseline_verdict([_f("link.shortener", Severity.LOW, "F1")])
    assert (result.verdict, result.score, result.reasons) == (Verdict.BENIGN, 1, ("F1",))


def test_medium_plus_low_reaches_suspicious() -> None:
    result = baseline_verdict(
        [
            _f("auth.reply_to_mismatch", Severity.MEDIUM, "F1"),
            _f("link.shortener", Severity.LOW, "F2"),
        ]
    )
    assert (result.verdict, result.score) == (Verdict.SUSPICIOUS, 4)


def test_one_high_is_suspicious() -> None:
    result = baseline_verdict([_f("lookalike.typosquat", Severity.HIGH, "F1")])
    assert (result.verdict, result.score) == (Verdict.SUSPICIOUS, 6)


def test_high_medium_low_reaches_malicious() -> None:
    result = baseline_verdict(
        [
            _f("auth.dmarc_fail", Severity.HIGH, "F1"),
            _f("auth.reply_to_mismatch", Severity.MEDIUM, "F2"),
            _f("link.shortener", Severity.LOW, "F3"),
        ]
    )
    assert (result.verdict, result.score) == (Verdict.MALICIOUS, 10)
    assert result.reasons == ("F1", "F2", "F3")


def test_two_independent_highs_are_malicious() -> None:
    result = baseline_verdict(
        [_f("auth.dmarc_fail", Severity.HIGH, "F1"), _f("lookalike.typosquat", Severity.HIGH, "F2")]
    )
    assert result.verdict is Verdict.MALICIOUS


# ---------- each code counts once ----------


def test_repeated_code_counts_once() -> None:
    findings = [_f("link.shortener", Severity.LOW, f"F{i}") for i in range(1, 6)]
    result = baseline_verdict(findings)
    assert result.score == 1
    assert result.reasons == ("F1", "F2", "F3", "F4", "F5")  # still all listed as evidence


def test_repeated_code_counts_at_its_highest_severity() -> None:
    result = baseline_verdict(
        [
            _f("attachment.extension_mismatch", Severity.MEDIUM, "F2"),
            _f("attachment.extension_mismatch", Severity.HIGH, "F1"),
        ]
    )
    assert result.score == 6  # not 3, not 9


# ---------- injection floor ----------


def test_visible_injection_floors_at_suspicious() -> None:
    result = baseline_verdict([_f("injection.visible", Severity.MEDIUM, "F1")])
    assert (result.verdict, result.score, result.floors) == (Verdict.SUSPICIOUS, 3, ("injection",))


def test_floor_is_recorded_only_when_it_changes_the_verdict() -> None:
    result = baseline_verdict([_f("injection.hidden", Severity.HIGH, "F1")])
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.floors == ()  # the score alone already made it suspicious


def test_floor_never_lowers_a_verdict() -> None:
    result = baseline_verdict(
        [
            _f("injection.hidden", Severity.HIGH, "F1"),
            _f("auth.dmarc_fail", Severity.HIGH, "F2"),
        ]
    )
    assert result.verdict is Verdict.MALICIOUS


# ---------- end to end ----------


def test_obvious_phish_is_malicious() -> None:
    msg = EmailMessage()
    msg["Authentication-Results"] = (
        "mx.example.com; spf=fail smtp.mailfrom=paypa1.com; dmarc=fail header.from=paypa1.com"
    )
    msg["From"] = "PayPal <service@paypa1.com>"
    msg["Subject"] = "Your account is limited"
    msg.set_content("Restore access now.")
    msg.add_alternative(
        '<p><a href="https://paypa1.com/login">https://www.paypal.com/signin</a></p>',
        subtype="html",
    )
    result = baseline_verdict(run_checks(parse_email(bytes(msg))))
    assert result.verdict is Verdict.MALICIOUS


def test_honest_newsletter_is_benign() -> None:
    msg = EmailMessage()
    msg["Authentication-Results"] = (
        "mx.example.com; spf=pass smtp.mailfrom=news.example.com; "
        "dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
    )
    msg["From"] = "Example News <news@example.com>"
    msg["Subject"] = "This week at Example"
    msg.set_content("Read our latest posts.")
    msg.add_alternative(
        '<div style="display:none">This week: three new posts</div>'
        '<p><a href="https://www.example.com/blog">Read the blog</a></p>',
        subtype="html",
    )
    result = baseline_verdict(run_checks(parse_email(bytes(msg))))
    assert result.verdict is Verdict.BENIGN
