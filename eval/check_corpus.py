from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from phishtriage.checks.baseline import baseline_verdict
from phishtriage.checks.runner import run_checks
from phishtriage.parse import DEFAULT_LIMITS, ParseError, ParseLimits, parse_email, run_sandboxed

_DETAIL_CHARS = 200
_PROGRESS_EVERY = 500
_COUNT_FIELDS = ("urls", "wrapped_urls", "attachments", "qr_codes")
_VERDICTS = ("benign", "suspicious", "malicious")


def _int(value: object) -> int:
    """A record count as int; missing or non-int values count as 0."""
    return value if isinstance(value, int) else 0


def run_one(path: Path, limits: ParseLimits, root: Path | None = None) -> dict[str, object]:
    """Parse one sample in the sandbox. Never raises: every outcome is a record."""

    record: dict[str, object] = {
        "path": str(path.relative_to(root)) if root else path.name,
        "sha256": None,
        "status": "ok",
        "reason": None,
        "detail": None,
    }

    start = time.monotonic()

    try:
        raw = path.read_bytes()
        record["sha256"] = hashlib.sha256(raw).hexdigest()
        parsed = run_sandboxed(parse_email, raw, limits)

    except ParseError as e:
        record["status"] = "parse_error"
        record["reason"] = e.reason
        record["detail"] = e.detail[:_DETAIL_CHARS]

    except Exception as e:
        record["status"] = "crash"
        record["reason"] = type(e).__name__
        record["detail"] = str(e)[:_DETAIL_CHARS]

    else:
        findings = run_checks(parsed)
        result = baseline_verdict(findings)

        record["verdict"] = str(result.verdict)
        record["score"] = result.score
        record["codes"] = sorted({finding.code for finding in findings})
        record["floors"] = list(result.floors)
        record["check_failed"] = sum(finding.code == "engine.check_failed" for finding in findings)

    record["seconds"] = round(time.monotonic() - start, 3)
    return record


_VERDICTS = ("benign", "suspicious", "malicious")


def summarize(records: list[dict[str, object]]) -> dict[str, object]:
    """Aggregate per-sample rule results. Pure: no I/O."""

    statuses = Counter(r["status"] for r in records)
    ok = [r for r in records if r["status"] == "ok"]
    n_ok = len(ok)

    verdict_count = Counter(r["verdict"] for r in ok)

    verdicts = {v: verdict_count[v] for v in _VERDICTS}

    # Recall
    flagged = verdicts["suspicious"] + verdicts["malicious"]

    recall = round(flagged / n_ok, 4) if n_ok else 0.0

    recall_malicious = round(verdicts["malicious"] / n_ok, 4) if n_ok else 0.0

    # How many emails each code fired in, most frequent first
    code_counts: Counter[str] = Counter()
    for r in ok:
        codes = r.get("codes")
        if isinstance(codes, list):
            code_counts.update(str(c) for c in codes)

    code_frequency = dict(sorted(code_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    # Engine health and misses
    failed = [r for r in ok if _int(r.get("check_failed")) > 0]

    check_failed_paths = [r["path"] for r in failed][:20]

    benign_paths = [r["path"] for r in ok if r.get("verdict") == "benign"][:20]

    # Scores
    scores = sorted(_int(r.get("score")) for r in ok)

    score_p50 = statistics.median(scores) if scores else 0

    score_p90 = (
        statistics.quantiles(scores, n=10)[8] if len(scores) >= 2 else (scores[-1] if scores else 0)
    )

    return {
        "total": len(records),
        "ok": statuses["ok"],
        "parse_error": statuses["parse_error"],
        "crash": statuses["crash"],
        "verdicts": verdicts,
        "recall": recall,
        "recall_malicious": recall_malicious,
        "code_frequency": code_frequency,
        "check_failed_emails": len(failed),
        "check_failed_paths": check_failed_paths,
        "benign_paths": benign_paths,
        "score_p50": score_p50,
        "score_p90": score_p90,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path.home() / "data" / "phishing_pot")
    parser.add_argument(
        "--out", type=Path, default=Path.home() / "data" / "phishing_pot.rules.jsonl"
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "phase2_rules_summary.json",
    )
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--limit", type=int, default=None)

    args = parser.parse_args()

    root = args.data.expanduser()

    files = sorted((root / "email").glob("*.eml"))

    if args.limit is not None:
        files = files[: args.limit]

    if not files:
        print(f"Error: no .eml files found in {root}/email", file=sys.stderr)
        return 2

    records: list[dict[str, object]] = []
    started = time.monotonic()
    crashes = 0

    with args.out.expanduser().open("w") as out, ThreadPoolExecutor(args.workers) as pool:
        futures = [pool.submit(run_one, f, DEFAULT_LIMITS, root) for f in files]

        for done, future in enumerate(as_completed(futures), start=1):
            record = future.result()  # never raises: run_one catches everything
            records.append(record)

            out.write(json.dumps(record) + "\n")
            out.flush()

            if record["status"] == "crash":
                crashes += 1

            if done % _PROGRESS_EVERY == 0 or done == len(files):
                elapsed = time.monotonic() - started
                print(
                    f"{done}/{len(files)}  crashes={crashes}  elapsed={elapsed:.0f}s",
                    file=sys.stderr,
                )

    summary = summarize(records)
    summary["workers"] = args.workers
    summary["wall_seconds"] = round(time.monotonic() - started, 1)

    args.summary.parent.mkdir(parents=True, exist_ok=True)

    with args.summary.open("w") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write("\n")

    print(json.dumps(summary, indent=2, sort_keys=True))

    return 1 if summary["crash"] or summary["check_failed_emails"] else 0


if __name__ == "__main__":
    sys.exit(main())
