from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace

from phishtriage.checks.attachments import check_attachments
from phishtriage.checks.auth import check_auth
from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.injection import check_injection
from phishtriage.checks.links import check_links
from phishtriage.checks.lookalike import check_lookalike
from phishtriage.parse.parsed import ParsedEmail

_MAX_MESSAGE_CHARS = 300
_MAX_REFS = 20

type Check = Callable[[ParsedEmail], Iterable[Finding]]

DEFAULT_CHECKS: tuple[Check, ...] = (
    check_auth,
    check_lookalike,
    check_links,
    check_attachments,
    check_injection,
)  # later units add their checks here


def run_checks(
    parsed: ParsedEmail, checks: Sequence[Check] = DEFAULT_CHECKS, max_findings: int = 100
) -> tuple[Finding, ...]:
    """Run checks on a parsed email and return findings."""

    all_findings: list[Finding] = []

    for check in checks:
        name = getattr(check, "__name__", repr(check))

        try:
            findings = list(check(parsed))
        except MemoryError:
            raise
        except Exception as e:
            findings = [
                Finding(
                    code="engine.check_failed",
                    severity=Severity.INFO,
                    message=f"{name} failed: {type(e).__name__}",
                )
            ]

        all_findings.extend(findings)

    normalized = [
        replace(f, message=f.message[:_MAX_MESSAGE_CHARS], refs=f.refs[:_MAX_REFS])
        for f in all_findings
    ]

    unique_findings = list(dict.fromkeys(normalized))

    unique_findings.sort(
        key=lambda f: (
            -f.severity,  # Sort by severity descending
            f.code,  # Then by code ascending
            f.message,  # Then by message ascending
            f.refs,  # Finally by refs ascending
        )
    )

    unique_findings = unique_findings[:max_findings]

    numbered = [replace(f, id=f"F{i}") for i, f in enumerate(unique_findings, start=1)]

    return tuple(numbered)
