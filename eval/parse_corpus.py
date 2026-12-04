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

from phishtriage.parse import DEFAULT_LIMITS, ParseError, ParseLimits, parse_email, run_sandboxed

_DETAIL_CHARS = 200
_PROGRESS_EVERY = 500
_COUNT_FIELDS = ("urls", "wrapped_urls", "attachments", "qr_codes")


def _int(value: object) -> int:
    """A record count as int; missing or non-int values count as 0."""
    return value if isinstance(value, int) else 0


def _count(records: list[dict[str, object]], field: str) -> int:
    """How many records have a positive value in `field`."""
    return sum(1 for r in records if _int(r.get(field)) > 0)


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
        record.update(
            {
                "parts": parsed.mime.part_count,
                "depth": parsed.mime.max_depth,
                "defects": len(parsed.mime.defects),
                "urls": len(parsed.urls),
                "wrapped_urls": sum(1 for u in parsed.urls if u.wrapper is not None),
                "attachments": len(parsed.attachments),
                "qr_codes": sum(len(a.qr_texts) for a in parsed.attachments),
                "hidden_spans": sum(len(h.hidden) for h in parsed.html),
                "zero_width": sum(h.zero_width_chars for h in parsed.html),
                "decode_errors": any(
                    p.decode_errors for p in parsed.bodies.plain + parsed.bodies.html
                ),
                "truncated": parsed.bodies.truncated,
            }
        )

    record["seconds"] = round(time.monotonic() - start, 3)
    return record


def summarize(records: list[dict[str, object]]) -> dict[str, object]:
    """Aggregate per-sample records. Pure: no I/O."""

    statuses = Counter(r["status"] for r in records)

    ok = [r for r in records if r["status"] == "ok"]

    seconds = sorted(float(r["seconds"]) for r in records)  # type: ignore[arg-type]

    summary: dict[str, object] = {
        "total": len(records),
        "ok": statuses["ok"],
        "parse_error": statuses["parse_error"],
        "crash": statuses["crash"],
        "parse_error_reasons": dict(
            Counter(r["reason"] for r in records if r["status"] == "parse_error")
        ),
        "crash_paths": [r["path"] for r in records if r["status"] == "crash"][:20],
    }

    for name in _COUNT_FIELDS:
        summary[name] = sum(_int(r.get(name)) for r in ok)

    summary["emails_with_hidden_text"] = _count(ok, "hidden_spans")
    summary["emails_with_zero_width"] = _count(ok, "zero_width")
    summary["emails_with_decode_errors"] = _count(ok, "decode_errors")

    # Timing
    if seconds:
        summary["seconds_p50"] = round(statistics.median(seconds), 3)
        summary["seconds_max"] = seconds[-1]

        summary["seconds_p95"] = round(
            statistics.quantiles(seconds, n=100)[94] if len(seconds) >= 2 else seconds[-1], 3
        )

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path.home() / "data" / "phishing_pot")
    parser.add_argument(
        "--out", type=Path, default=Path.home() / "data" / "phishing_pot.parse.jsonl"
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "phase1_parse_summary.json",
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

    return 1 if summary["crash"] else 0


if __name__ == "__main__":
    sys.exit(main())
