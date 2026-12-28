"""Tests for the intel corpus runner (fake clients, temporary snapshot folder)."""

from datetime import UTC, datetime
from pathlib import Path

from eval.intel_corpus import run_one, select_sample, summarize

from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
PHISH = (
    b"From: PayPal <service@paypa1.com>\r\n"
    b"Subject: Account limited\r\n"
    b"Date: Tue, 01 Dec 2026 12:00:00 +0000\r\n\r\n"
    b"Restore access at https://paypa1.com/login\r\n"
)


class FakeRdap:
    source = "rdap"
    kinds = frozenset({IndicatorKind.DOMAIN})

    def __init__(self) -> None:
        self.calls = 0

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult:
        self.calls += 1
        data = {"registered": "2026-11-29T00:00:00+00:00"}  # 2 days before the email
        return IntelResult(self.source, indicator, LookupStatus.FOUND, data, now or NOW)


class Exploding:
    source = "rdap"
    kinds = frozenset({IndicatorKind.DOMAIN})

    async def lookup(self, indicator: Indicator, now: datetime | None = None) -> IntelResult:
        raise AssertionError("should have used the snapshot")


def test_select_sample_is_deterministic() -> None:
    files = [Path(f"sample-{i}.eml") for i in range(100)]
    a = select_sample(files, 10, seed=7715)
    assert a == select_sample(list(reversed(files)), 10, seed=7715)  # input order doesn't matter
    assert len(a) == 10
    assert a == sorted(a)
    assert set(a) <= set(files)
    assert select_sample(files, 500, seed=1) == sorted(files)


async def test_intel_upgrades_the_verdict_and_writes_a_snapshot(tmp_path: Path) -> None:
    sample = tmp_path / "email" / "phish.eml"
    sample.parent.mkdir()
    sample.write_bytes(PHISH)
    snaps = tmp_path / "snaps"
    snaps.mkdir()
    rdap = FakeRdap()

    rec = await run_one(sample, tmp_path, [rdap], snaps, NOW)
    assert rec["status"] == "ok"
    assert rec["path"] == "email/phish.eml"
    assert rec["rules_verdict"] == "suspicious"
    assert rec["intel_verdict"] == "malicious"
    assert "intel.domain_new" in rec["intel_codes"]  # type: ignore[operator]
    assert rec["from_snapshot"] is False
    assert rdap.calls == 1
    assert len(list(snaps.glob("*.json"))) == 1
    assert not list(snaps.glob("*.tmp"))

    again = await run_one(sample, tmp_path, [Exploding()], snaps, NOW)
    assert again["from_snapshot"] is True
    assert again["intel_verdict"] == "malicious"
    assert rec["intel_verdict_no_unreg"] == "malicious"


async def test_parse_error_is_recorded(tmp_path: Path) -> None:
    bad = tmp_path / "junk.eml"
    bad.write_bytes(b"\x00\x01 junk")
    rec = await run_one(bad, tmp_path, [], tmp_path, NOW)
    assert (rec["status"], rec["reason"]) == ("parse_error", "not_an_email")


def _ok(
    rules: str,
    intel: str,
    codes: list[str],
    errors: dict[str, int] | None = None,
    no_unreg: str | None = None,
) -> dict[str, object]:
    return {
        "path": "x",
        "status": "ok",
        "seconds": 1.0,
        "rules_verdict": rules,
        "intel_verdict": intel,
        "rules_score": 0,
        "intel_score": 0,
        "intel_codes": codes,
        "indicators": 4,
        "lookups": 6,
        "lookup_errors": errors or {},
        "from_snapshot": False,
        "intel_verdict_no_unreg": no_unreg or intel,
    }


def test_summarize() -> None:
    records: list[dict[str, object]] = [
        _ok("suspicious", "malicious", ["intel.domain_new"]),
        _ok(
            "benign",
            "suspicious",
            ["intel.domain_new", "intel.urlhaus_listed"],
            {"urlhaus": 2},
            no_unreg="benign",
        ),
        _ok("benign", "benign", [], {"urlhaus": 1, "rdap": 1}),
        _ok("malicious", "malicious", []),
        {"path": "y", "status": "parse_error", "reason": "not_an_email", "seconds": 0.1},
    ]
    s = summarize(records)
    assert (s["total"], s["ok"], s["parse_error"], s["crash"]) == (5, 4, 1, 0)
    assert (s["rules_recall"], s["intel_recall"]) == (0.5, 0.75)
    assert (s["rules_malicious"], s["intel_malicious"]) == (0.25, 0.5)
    assert s["upgraded"] == 2
    assert s["intel_code_frequency"] == {"intel.domain_new": 2, "intel.urlhaus_listed": 1}
    assert s["lookup_errors"] == {"urlhaus": 3, "rdap": 1}
    assert s["avg_indicators"] == 4.0
    assert s["intel_recall_no_unreg"] == 0.5
    assert s["intel_malicious_no_unreg"] == 0.5


def test_summarize_empty() -> None:
    s = summarize([])
    assert (s["total"], s["rules_recall"], s["intel_recall"]) == (0, 0.0, 0.0)
