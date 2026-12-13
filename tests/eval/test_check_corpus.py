"""Tests for the rules corpus runner."""

from pathlib import Path
from typing import NoReturn

import pytest
from eval.check_corpus import run_one, summarize

from eval import check_corpus
from phishtriage.parse import DEFAULT_LIMITS

PHISH = (
    b"Authentication-Results: mx.example.com; dmarc=fail header.from=paypa1.com\r\n"
    b"From: PayPal <service@paypa1.com>\r\n"
    b"Subject: Account limited\r\n"
    b"Content-Type: text/html\r\n\r\n"
    b'<p><a href="https://paypa1.com/login">https://www.paypal.com/signin</a></p>\r\n'
)


def test_ok_record(tmp_path: Path) -> None:
    path = tmp_path / "phish.eml"
    path.write_bytes(PHISH)
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "ok"
    assert rec["verdict"] == "malicious"
    assert isinstance(rec["score"], int)
    codes = rec["codes"]
    assert isinstance(codes, list)
    assert codes == sorted(set(codes))
    assert "lookalike.typosquat" in codes
    assert rec["check_failed"] == 0


def test_parse_error_record_has_no_verdict(tmp_path: Path) -> None:
    path = tmp_path / "junk.eml"
    path.write_bytes(b"\x00\x01 junk")
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "parse_error"
    assert "verdict" not in rec


def _boom(*_args: object, **_kwargs: object) -> NoReturn:
    raise RuntimeError("unexpected")


def test_crash_is_recorded_not_raised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "phish.eml"
    path.write_bytes(PHISH)
    monkeypatch.setattr(check_corpus, "run_sandboxed", _boom)
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "crash"
    assert rec["reason"] == "RuntimeError"


def _ok(
    path: str, verdict: str, score: int, codes: list[str], check_failed: int = 0
) -> dict[str, object]:
    return {
        "path": path,
        "status": "ok",
        "verdict": verdict,
        "score": score,
        "codes": codes,
        "floors": [],
        "check_failed": check_failed,
        "seconds": 0.1,
    }


def test_summarize() -> None:
    records: list[dict[str, object]] = [
        _ok("a", "malicious", 12, ["auth.dmarc_fail", "lookalike.typosquat"]),
        _ok("b", "suspicious", 6, ["lookalike.typosquat"]),
        _ok("c", "benign", 1, ["link.shortener"]),
        _ok("d", "benign", 0, [], check_failed=1),
        {"path": "e", "status": "parse_error", "reason": "not_an_email", "seconds": 0.1},
    ]
    s = summarize(records)
    assert (s["total"], s["ok"], s["parse_error"], s["crash"]) == (5, 4, 1, 0)
    assert s["verdicts"] == {"benign": 2, "suspicious": 1, "malicious": 1}
    assert s["recall"] == 0.5
    assert s["recall_malicious"] == 0.25
    assert s["code_frequency"] == {
        "lookalike.typosquat": 2,
        "auth.dmarc_fail": 1,
        "link.shortener": 1,
    }
    assert list(s["code_frequency"]) == ["lookalike.typosquat", "auth.dmarc_fail", "link.shortener"]
    assert s["check_failed_emails"] == 1
    assert s["check_failed_paths"] == ["d"]
    assert s["benign_paths"] == ["c", "d"]


def test_summarize_empty() -> None:
    s = summarize([])
    assert s["total"] == 0
    assert s["recall"] == 0.0
    assert s["verdicts"] == {"benign": 0, "suspicious": 0, "malicious": 0}
