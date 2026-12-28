from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from phishtriage.checks.findings import Finding, Severity
from phishtriage.intel.errors import IntelError
from phishtriage.intel.fields import int_field
from phishtriage.intel.indicators import IndicatorRefs
from phishtriage.intel.models import Indicator, IndicatorKind, IntelResult, LookupStatus
from phishtriage.parse.parsed import ParsedEmail

_MAX_CLOCK_SKEW = timedelta(days=1)


def _shown(indicator: Indicator) -> str:
    """How an indicator appears in messages: a URL's host only, never its path."""

    if indicator.kind is IndicatorKind.URL:
        return urlsplit(indicator.value).hostname or "a link"

    return indicator.value


def _parse_iso(value: object) -> datetime | None:
    """ISO date string → aware UTC datetime; None if missing or invalid."""

    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)

        except ValueError:
            return None

    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)

        return value.astimezone(UTC)

    return None


def reference_time(parsed: ParsedEmail, now: datetime) -> datetime:
    """When the email was sent, if its Date header is believable; otherwise now."""

    sent = parsed.headers.date

    if sent is not None and sent <= now + _MAX_CLOCK_SKEW:
        return sent

    return now


def _rdap(r: IntelResult, refs: tuple[str, ...], reference: datetime) -> list[Finding]:
    if r.status is LookupStatus.NOT_FOUND:
        return [
            Finding(
                "intel.domain_unregistered",
                Severity.MEDIUM,
                f"{r.indicator.value} is not a registered domain",
                refs,
            )
        ]

    registered = _parse_iso(r.data.get("registered"))
    if registered is None:
        return []

    age = reference - registered

    if age < timedelta(0) or age.days > 30:
        return []

    severity = Severity.HIGH if age.days <= 7 else Severity.MEDIUM

    return [
        Finding(
            "intel.domain_new",
            severity,
            f"{r.indicator.value} was registered {age.days} day(s) before the email",
            refs,
        )
    ]


def _urlhaus(r: IntelResult, refs: tuple[str, ...]) -> list[Finding]:
    threats = r.data.get("threats")
    threat = (
        r.data.get("threat")
        or (threats[0] if isinstance(threats, list) and threats else None)
        or "malware"
    )

    return [
        Finding(
            "intel.urlhaus_listed",
            Severity.HIGH,
            f"URLhaus lists {_shown(r.indicator)} ({threat})",
            refs,
        )
    ]


def _threatfox(r: IntelResult, refs: tuple[str, ...]) -> list[Finding]:
    malware = r.data.get("malware")
    names = ", ".join(malware[:3]) if isinstance(malware, list) and malware else "malware"

    return [
        Finding(
            "intel.threatfox_listed",
            Severity.HIGH,
            f"ThreatFox lists {_shown(r.indicator)} ({names})",
            refs,
        )
    ]


def _malwarebazaar(r: IntelResult, refs: tuple[str, ...]) -> list[Finding]:
    family = r.data.get("signature") or "unknown family"

    return [
        Finding(
            "intel.known_malware",
            Severity.CRITICAL,
            f"Attachment is a known malware sample ({family})",
            refs,
        )
    ]


def _virustotal(r: IntelResult, refs: tuple[str, ...]) -> list[Finding]:
    n = int_field(r.data.get("malicious")) or 0

    if n >= 3:
        return [
            Finding(
                "intel.vt_malicious",
                Severity.HIGH,
                f"{n} VirusTotal engines flag {_shown(r.indicator)}",
                refs,
            )
        ]

    if n in (1, 2):
        return [
            Finding(
                "intel.vt_flagged",
                Severity.MEDIUM,
                f"{n} VirusTotal engines flag {_shown(r.indicator)}",
                refs,
            )
        ]

    return []


def intel_findings(
    items: Sequence[IndicatorRefs],
    results: Sequence[IntelResult],
    errors: Sequence[IntelError],
    reference: datetime,
) -> list[Finding]:
    """Findings from lookup results, citing where each indicator appears; plus failure notes."""

    refs_for = {item.indicator: item.refs for item in items}
    findings: list[Finding] = []

    for r in results:
        refs = refs_for.get(r.indicator, ())
        if r.source == "rdap":
            findings += _rdap(r, refs, reference)
        elif r.status is not LookupStatus.FOUND:
            continue  # only RDAP's "not found" means anything
        elif r.source == "urlhaus":
            findings += _urlhaus(r, refs)
        elif r.source == "threatfox":
            findings += _threatfox(r, refs)
        elif r.source == "malwarebazaar":
            findings += _malwarebazaar(r, refs)
        elif r.source == "virustotal":
            findings += _virustotal(r, refs)

    # One INFO finding per source that failed
    counts = Counter(e.source for e in errors)

    for source, n in counts.items():
        findings.append(
            Finding(
                "intel.lookup_failed",
                Severity.INFO,
                f"{n} {source} lookup(s) failed",
                tuple(f"lookup.{source}" for _ in range(n)),
            )
        )

    return findings
