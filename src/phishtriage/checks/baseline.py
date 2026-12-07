from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from phishtriage.checks.findings import Finding, Severity

_POINTS: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
    Severity.CRITICAL: 10,
}
_MALICIOUS_AT = 10
_SUSPICIOUS_AT = 4
_INJECTION_PREFIX = "injection."


class Verdict(StrEnum):
    """Verdict of a check."""

    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass(frozen=True, slots=True)
class BaselineVerdict:
    """Verdict of a baseline check."""

    verdict: Verdict
    score: int
    reasons: tuple[str, ...] = ()
    floors: tuple[str, ...] = ()


def baseline_verdict(findings: Sequence[Finding]) -> BaselineVerdict:
    """Score findings (each code once, at its worst severity) and apply the injection floor."""

    worst: dict[str, Severity] = {}

    for f in findings:
        if f.code not in worst or f.severity > worst[f.code]:
            worst[f.code] = f.severity

    score = sum(_POINTS[severity] for severity in worst.values())

    if score >= _MALICIOUS_AT:
        verdict = Verdict.MALICIOUS
    elif score >= _SUSPICIOUS_AT:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.BENIGN

    floors: tuple[str, ...] = ()

    has_injection = any(code.startswith(_INJECTION_PREFIX) for code in worst)

    if has_injection and verdict is Verdict.BENIGN:
        verdict = Verdict.SUSPICIOUS
        floors = ("injection",)

    reasons = tuple(f.id for f in findings if _POINTS[f.severity] > 0)

    return BaselineVerdict(verdict, score, reasons, floors)
