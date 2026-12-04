"""Tests for the corpus runner's per-sample and summary logic."""

from pathlib import Path
from typing import NoReturn

import pytest
from eval.parse_corpus import run_one, summarize

from eval import parse_corpus
from phishtriage.parse import DEFAULT_LIMITS

GOOD = (
    b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/html\r\n\r\n"
    b'<p>hi <a href="https://evil.test/x">x</a></p><div hidden>secret</div>\r\n'
)


def test_ok_record(tmp_path: Path) -> None:
    path = tmp_path / "good.eml"
    path.write_bytes(GOOD)
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "ok"
    assert rec["reason"] is None
    assert rec["urls"] == 1
    assert rec["hidden_spans"] == 1
    assert len(str(rec["sha256"])) == 64


def test_parse_error_record(tmp_path: Path) -> None:
    path = tmp_path / "junk.eml"
    path.write_bytes(b"\x00\x01 junk")
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "parse_error"
    assert rec["reason"] == "not_an_email"
    assert "urls" not in rec


def _boom(*_args: object, **_kwargs: object) -> NoReturn:
    raise RuntimeError("x" * 500)


def test_crash_record_is_captured_not_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "good.eml"
    path.write_bytes(GOOD)
    monkeypatch.setattr(parse_corpus, "run_sandboxed", _boom)
    rec = run_one(path, DEFAULT_LIMITS)
    assert rec["status"] == "crash"
    assert rec["reason"] == "RuntimeError"
    assert len(str(rec["detail"])) <= 200


def test_summarize() -> None:
    records: list[dict[str, object]] = [
        {
            "path": "a",
            "status": "ok",
            "seconds": 0.1,
            "urls": 3,
            "wrapped_urls": 1,
            "attachments": 1,
            "qr_codes": 0,
            "hidden_spans": 2,
            "zero_width": 0,
            "decode_errors": False,
        },
        {
            "path": "b",
            "status": "ok",
            "seconds": 0.3,
            "urls": 0,
            "wrapped_urls": 0,
            "attachments": 0,
            "qr_codes": 1,
            "hidden_spans": 0,
            "zero_width": 4,
            "decode_errors": True,
        },
        {"path": "c", "status": "parse_error", "reason": "too_many_parts", "seconds": 0.2},
        {"path": "d", "status": "crash", "reason": "RuntimeError", "seconds": 0.5},
    ]
    s = summarize(records)
    assert s["total"] == 4
    assert s["ok"] == 2
    assert s["parse_error"] == 1
    assert s["crash"] == 1
    assert s["crash_paths"] == ["d"]
    assert s["parse_error_reasons"] == {"too_many_parts": 1}
    assert s["urls"] == 3
    assert s["wrapped_urls"] == 1
    assert s["qr_codes"] == 1
    assert s["emails_with_hidden_text"] == 1
    assert s["emails_with_zero_width"] == 1
    assert s["emails_with_decode_errors"] == 1
    assert s["seconds_max"] == 0.5


def test_summarize_empty() -> None:
    assert summarize([])["total"] == 0
