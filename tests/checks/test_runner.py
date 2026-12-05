"""Tests for Finding, the evidence-ref helpers, and run_checks."""

import dataclasses
from collections.abc import Iterator

import pytest

from phishtriage.checks.findings import (
    Finding,
    Severity,
    ref_attachment,
    ref_header,
    ref_hidden,
    ref_received,
    ref_url,
)
from phishtriage.checks.runner import run_checks
from phishtriage.parse import ParsedEmail, parse_email


@pytest.fixture(scope="module")
def parsed() -> ParsedEmail:
    return parse_email(b"From: a@example.com\r\nSubject: hello\r\n\r\nbody\r\n")


def _f(
    code: str,
    severity: Severity = Severity.LOW,
    message: str = "m",
    refs: tuple[str, ...] = (),
) -> Finding:
    return Finding(code=code, severity=severity, message=message, refs=refs)


# ---------- Severity and Finding ----------


def test_severities_are_ordered() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


def test_finding_is_frozen_and_starts_without_an_id() -> None:
    f = _f("auth.dmarc_fail")
    assert f.id == ""
    with pytest.raises(dataclasses.FrozenInstanceError):
        f.id = "F1"  # type: ignore[misc]


@pytest.mark.parametrize(
    "code", ["auth.dmarc_fail", "link.anchor_mismatch", "engine.check_failed", "a.b.c"]
)
def test_valid_codes(code: str) -> None:
    assert _f(code).code == code


@pytest.mark.parametrize("code", ["", "auth", "Auth.fail", "auth..fail", "auth.fail!", ".auth"])
def test_invalid_codes(code: str) -> None:
    with pytest.raises(ValueError, match="code"):
        _f(code)


# ---------- refs ----------


def test_ref_helpers() -> None:
    assert ref_header("Reply-To") == "header:reply-to"
    assert ref_url(3) == "url:3"
    assert ref_attachment(0) == "attachment:0"
    assert ref_received(2) == "received:2"
    assert ref_hidden(0, 1) == "html:0/hidden:1"


# ---------- run_checks ----------


def test_no_checks_no_findings(parsed: ParsedEmail) -> None:
    assert run_checks(parsed, ()) == ()


def test_checks_receive_the_parsed_email(parsed: ParsedEmail) -> None:
    def subject_check(p: ParsedEmail) -> Iterator[Finding]:
        yield _f("test.subject", message=p.headers.subject or "")

    (f,) = run_checks(parsed, (subject_check,))
    assert f.message == "hello"
    assert f.id == "F1"


def test_sorted_by_severity_then_code_and_numbered(parsed: ParsedEmail) -> None:
    def first(p: ParsedEmail) -> list[Finding]:
        return [_f("b.low", Severity.LOW), _f("a.high", Severity.HIGH)]

    def second(p: ParsedEmail) -> list[Finding]:
        return [_f("a.low", Severity.LOW)]

    result = run_checks(parsed, (first, second))
    assert [(f.id, f.code) for f in result] == [("F1", "a.high"), ("F2", "a.low"), ("F3", "b.low")]


def test_deterministic(parsed: ParsedEmail) -> None:
    def check(p: ParsedEmail) -> list[Finding]:
        return [
            _f("x.one", Severity.MEDIUM),
            _f("x.two", Severity.MEDIUM),
            _f("y.one", Severity.HIGH),
        ]

    assert run_checks(parsed, (check,)) == run_checks(parsed, (check,))


def test_failing_check_is_isolated(parsed: ParsedEmail) -> None:
    def broken(p: ParsedEmail) -> list[Finding]:
        raise ValueError("bug")

    def fine(p: ParsedEmail) -> list[Finding]:
        return [_f("test.ok", Severity.MEDIUM)]

    result = run_checks(parsed, (broken, fine))
    assert {f.code for f in result} == {"test.ok", "engine.check_failed"}
    failed = next(f for f in result if f.code == "engine.check_failed")
    assert failed.severity is Severity.INFO
    assert "broken" in failed.message
    assert "ValueError" in failed.message


def test_generator_failing_midway_keeps_nothing_from_that_check(parsed: ParsedEmail) -> None:
    def half(p: ParsedEmail) -> Iterator[Finding]:
        yield _f("test.partial", Severity.HIGH)
        raise RuntimeError("later bug")

    result = run_checks(parsed, (half,))
    assert [f.code for f in result] == ["engine.check_failed"]


def test_invalid_code_from_a_check_is_isolated(parsed: ParsedEmail) -> None:
    def bad(p: ParsedEmail) -> list[Finding]:
        return [_f("NotValid")]

    (f,) = run_checks(parsed, (bad,))
    assert f.code == "engine.check_failed"
    assert "ValueError" in f.message


def test_memory_error_propagates(parsed: ParsedEmail) -> None:
    def oom(p: ParsedEmail) -> list[Finding]:
        raise MemoryError

    with pytest.raises(MemoryError):
        run_checks(parsed, (oom,))


def test_duplicates_are_removed(parsed: ParsedEmail) -> None:
    def twice(p: ParsedEmail) -> list[Finding]:
        return [_f("test.dup", refs=("url:0",)), _f("test.dup", refs=("url:0",))]

    assert len(run_checks(parsed, (twice,))) == 1


def test_message_and_refs_are_capped(parsed: ParsedEmail) -> None:
    def big(p: ParsedEmail) -> list[Finding]:
        return [_f("test.big", message="x" * 1000, refs=tuple(f"url:{i}" for i in range(50)))]

    (f,) = run_checks(parsed, (big,))
    assert len(f.message) == 300
    assert len(f.refs) == 20
    assert f.refs[0] == "url:0"


def test_max_findings_keeps_the_most_severe(parsed: ParsedEmail) -> None:
    def many(p: ParsedEmail) -> list[Finding]:
        return [_f(f"test.low{i}", Severity.LOW) for i in range(5)] + [
            _f("test.crit", Severity.CRITICAL)
        ]

    result = run_checks(parsed, (many,), max_findings=3)
    assert [f.id for f in result] == ["F1", "F2", "F3"]
    assert result[0].code == "test.crit"
