from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import statistics
import sys
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from phishtriage.checks.baseline import baseline_verdict
from phishtriage.checks.intel import intel_findings, reference_time
from phishtriage.checks.runner import run_checks
from phishtriage.config import get_settings
from phishtriage.db import create_engine
from phishtriage.intel.cache import IntelCache
from phishtriage.intel.clients import open_clients
from phishtriage.intel.enrich import (
    Enrichment,
    LookupClient,
    enrich,
    enrichment_from_dict,
    enrichment_to_dict,
)
from phishtriage.intel.indicators import collect_indicators
from phishtriage.parse import ParseError, parse_email, run_sandboxed

_RANK = {"benign": 0, "suspicious": 1, "malicious": 2}
_PROGRESS_EVERY = 25
_DETAIL_CHARS = 200
_HINDSIGHT_CODE = "intel.domain_unregistered"


def select_sample(files: Sequence[Path], n: int, seed: int) -> list[Path]:
    """A fixed random sample: same files, same seed, same result. Returned sorted."""

    if n >= len(files):
        return sorted(files)

    ranked = sorted(
        files,
        key=lambda path: hashlib.sha256(f"{seed}:{path}".encode()).digest(),
    )

    return sorted(ranked[:n])


def _snapshot_path(snapshot_dir: Path, raw: bytes) -> Path:
    """One snapshot per distinct email, named by the hash of its bytes."""

    return snapshot_dir / f"{hashlib.sha256(raw).hexdigest()}.json"


def _load_snapshot(path: Path) -> Enrichment | None:
    """The frozen enrichment, or None if there's no snapshot yet."""

    if not path.exists():
        return None

    return enrichment_from_dict(json.loads(path.read_text()))


def _save_snapshot(path: Path, enrichment: Enrichment) -> None:
    """Write atomically: a crash mid-write never leaves a broken snapshot."""

    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(enrichment_to_dict(enrichment), indent=2))
    os.replace(tmp, path)


async def run_one(
    path: Path,
    root: Path,
    clients: Sequence[LookupClient],
    snapshot_dir: Path,
    now: datetime,
) -> dict[str, object]:
    """Rules and rules+intel verdicts for one sample. Never raises (except MemoryError)."""

    record: dict[str, object] = {"path": str(path.relative_to(root)), "status": "ok"}
    start = time.monotonic()

    try:
        raw = path.read_bytes()

        parsed = await asyncio.to_thread(run_sandboxed, parse_email, raw)

        rules = run_checks(parsed)
        rules_result = baseline_verdict(rules)

        items = collect_indicators(parsed)
        snap = _snapshot_path(snapshot_dir, raw)
        enrichment = _load_snapshot(snap)
        from_snapshot = enrichment is not None

        if enrichment is None:
            enrichment = await enrich(items, clients, now=now)
            _save_snapshot(snap, enrichment)

        intel = intel_findings(
            items, enrichment.results, enrichment.errors, reference_time(parsed, now)
        )

        combined_result = baseline_verdict([*rules, *intel])

        no_unreg = baseline_verdict([*rules, *(f for f in intel if f.code != _HINDSIGHT_CODE)])

        record["intel_verdict_no_unreg"] = str(no_unreg.verdict)

        record.update(
            {
                "rules_verdict": str(rules_result.verdict),
                "rules_score": rules_result.score,
                "intel_verdict": str(combined_result.verdict),
                "intel_score": combined_result.score,
                "intel_codes": sorted({f.code for f in intel}),
                "indicators": len(items),
                "lookups": len(enrichment.results),
                "lookup_errors": dict(Counter(e.source for e in enrichment.errors)),
                "from_snapshot": from_snapshot,
            }
        )

    except ParseError as e:
        record.update(status="parse_error", reason=e.reason, detail=e.detail[:_DETAIL_CHARS])

    except MemoryError:
        raise

    except Exception as e:
        record.update(status="crash", reason=type(e).__name__, detail=str(e)[:_DETAIL_CHARS])
    record["seconds"] = round(time.monotonic() - start, 3)

    return record


def _int(value: object) -> int:
    return value if isinstance(value, int) else 0


def _share(count: int, total: int) -> float:
    return round(count / total, 4) if total else 0.0


def summarize(records: list[dict[str, object]]) -> dict[str, object]:
    """Aggregate per-sample records. Pure: no I/O."""

    statuses = Counter(r["status"] for r in records)
    ok = [r for r in records if r["status"] == "ok"]
    n = len(ok)

    def flagged(key: str) -> int:
        return sum(1 for r in ok if r.get(key) in ("suspicious", "malicious"))

    def malicious(key: str) -> int:
        return sum(1 for r in ok if r.get(key) == "malicious")

    codes: Counter[str] = Counter()
    errors: Counter[str] = Counter()

    for r in ok:
        rc = r.get("intel_codes")

        if isinstance(rc, list):
            codes.update(str(c) for c in rc)

        re_ = r.get("lookup_errors")

        if isinstance(re_, dict):
            for source, count in re_.items():
                errors[str(source)] += _int(count)

    upgraded = sum(
        1
        for r in ok
        if _RANK.get(str(r.get("intel_verdict")), 0) > _RANK.get(str(r.get("rules_verdict")), 0)
    )

    indicators = [_int(r.get("indicators")) for r in ok]

    return {
        "total": len(records),
        "ok": statuses["ok"],
        "parse_error": statuses["parse_error"],
        "crash": statuses["crash"],
        "rules_recall": _share(flagged("rules_verdict"), n),
        "intel_recall": _share(flagged("intel_verdict"), n),
        "rules_malicious": _share(malicious("rules_verdict"), n),
        "intel_malicious": _share(malicious("intel_verdict"), n),
        "upgraded": upgraded,
        "intel_code_frequency": dict(sorted(codes.items(), key=lambda kv: (-kv[1], kv[0]))),
        "lookup_errors": dict(sorted(errors.items(), key=lambda kv: (-kv[1], kv[0]))),
        "from_snapshot": sum(1 for r in ok if r.get("from_snapshot") is True),
        "avg_indicators": round(statistics.mean(indicators), 2) if indicators else 0.0,
        "intel_recall_no_unreg": _share(flagged("intel_verdict_no_unreg"), n),
        "intel_malicious_no_unreg": _share(malicious("intel_verdict_no_unreg"), n),
    }


async def main_async(args: argparse.Namespace) -> int:
    root = args.data.expanduser()
    files = sorted((root / "email").glob("*.eml"))

    if not files:
        print(f"Error: no .eml files found in {root}/email", file=sys.stderr)
        return 2

    sample = select_sample(files, args.n, args.seed)

    args.sample_list.parent.mkdir(parents=True, exist_ok=True)
    args.sample_list.write_text("".join(f"{p.name}\n" for p in sample))

    snapshot_dir = args.snapshots.expanduser()
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    engine = create_engine()
    now = datetime.now(UTC)
    records: list[dict[str, object]] = []
    started = time.monotonic()

    try:
        async with open_clients(get_settings(), IntelCache(engine)) as clients:
            with args.out.expanduser().open("w") as out:
                for done, path in enumerate(sample, start=1):
                    record = await run_one(path, root, clients, snapshot_dir, now)
                    records.append(record)
                    out.write(json.dumps(record) + "\n")
                    out.flush()

                    if done % _PROGRESS_EVERY == 0 or done == len(sample):
                        elapsed = time.monotonic() - started
                        print(f"{done}/{len(sample)}  elapsed={elapsed:.0f}s", file=sys.stderr)
    finally:
        await engine.dispose()

    summary = summarize(records)
    summary["wall_seconds"] = round(time.monotonic() - started, 1)
    summary["sources"] = sorted({c.source for c in clients}) if records else []

    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2) + "\n")

    print(json.dumps(summary, indent=2))

    return 1 if summary["crash"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)

    here = Path(__file__).resolve().parent

    parser.add_argument("--data", type=Path, default=Path.home() / "data" / "phishing_pot")
    parser.add_argument("--n", type=int, default=500)
    parser.add_argument("--seed", type=int, default=7715)
    parser.add_argument("--snapshots", type=Path, default=Path.home() / "data" / "snapshots")
    parser.add_argument(
        "--out", type=Path, default=Path.home() / "data" / "phishing_pot.intel.jsonl"
    )
    parser.add_argument(
        "--summary", type=Path, default=here / "results" / "phase3_intel_summary.json"
    )
    parser.add_argument("--sample-list", type=Path, default=here / "results" / "phase3_sample.txt")

    return asyncio.run(main_async(parser.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
