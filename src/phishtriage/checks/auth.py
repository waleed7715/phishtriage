import re

from phishtriage.checks.auth_results import AuthResult, parse_auth_results
from phishtriage.checks.findings import Finding, Severity, ref_header
from phishtriage.parse import ParsedEmail
from phishtriage.parse.domains import domain_info

_AR_REF = ref_header("Authentication-Results")
_EMAIL_IN_TEXT_RE = re.compile(r"[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)


def _reg(domain: str) -> str:
    """Registrable domain, falling back to the lowercased domain (IPs, unknown TLDs)."""

    return domain_info(domain).registrable or domain.lower()


def _trusted_results(parsed: ParsedEmail) -> list[AuthResult]:
    """Verdicts from the topmost Authentication-Results header only."""

    results = parse_auth_results(parsed.headers.auth_results)
    return [r for r in results if r.header_index == 0]


def _verdict_findings(parsed: ParsedEmail) -> list[Finding]:
    """Findings based on the topmost Authentication-Results header only."""

    if not parsed.headers.auth_results:
        return [
            Finding(
                "auth.no_results", Severity.INFO, "No Authentication-Results header", (_AR_REF,)
            )
        ]

    trusted = _trusted_results(parsed)
    findings: list[Finding] = []

    # Group by method so each rule reads cleanly:

    by_method: dict[str, list[AuthResult]] = {}
    for r in trusted:
        by_method.setdefault(r.method, []).append(r)

    for r in by_method.get("dmarc", []):
        if r.result == "fail":
            domain = r.prop("header.from") or "unknown domain"
            findings.append(
                Finding("auth.dmarc_fail", Severity.HIGH, f"DMARC failed for {domain}", (_AR_REF,))
            )

    for r in by_method.get("compauth", []):
        if r.result == "fail":
            findings.append(
                Finding(
                    "auth.compauth_fail", Severity.HIGH, "Microsoft CompAuth failed", (_AR_REF,)
                )
            )

    for r in by_method.get("spf", []):
        if r.result == "fail":
            mailfrom = r.prop("smtp.mailfrom") or "unknown sender"
            findings.append(
                Finding("auth.spf_fail", Severity.MEDIUM, f"SPF failed for {mailfrom}", (_AR_REF,))
            )

        elif r.result == "softfail":
            findings.append(Finding("auth.spf_softfail", Severity.LOW, "SPF softfail", (_AR_REF,)))

    dkim_results = by_method.get("dkim", [])

    failed = [r for r in dkim_results if r.result == "fail"]
    passed = [r for r in dkim_results if r.result == "pass"]

    if failed and not passed:
        domains = sorted({d for r in failed if (d := r.prop("header.d"))})

        message = (
            f"DKIM failed for signer domain(s): {', '.join(domains)}" if domains else "DKIM failed"
        )

        findings.append(Finding("auth.dkim_fail", Severity.MEDIUM, message, (_AR_REF,)))

    for r in dkim_results:
        if r.result == "temperror":
            findings.append(
                Finding("auth.dkim_temperror", Severity.LOW, "DKIM temporary error", (_AR_REF,))
            )

        elif r.result == "permerror":
            findings.append(
                Finding("auth.dkim_permerror", Severity.LOW, "DKIM permanent error", (_AR_REF,))
            )

    return findings


def _mismatch_findings(parsed: ParsedEmail) -> list[Finding]:
    """Findings based on mismatches between From and other headers."""

    findings: list[Finding] = []

    h = parsed.headers

    if not h.from_ or not h.from_[0].domain:
        return []

    from_addr = h.from_[0]

    # Sender domain must be a real internet domain
    info = domain_info(from_addr.domain)
    if info.registrable is None and not info.is_ip:
        findings.append(
            Finding(
                "auth.invalid_sender_domain",
                Severity.MEDIUM,
                f"Sender domain {from_addr.domain} is not a valid internet domain",
                (ref_header("From"),),
            )
        )

    from_reg = _reg(from_addr.domain)

    for m in _EMAIL_IN_TEXT_RE.finditer(from_addr.display_name):
        shown = m.group(1).lower()

        if _reg(shown) != from_reg:
            findings.append(
                Finding(
                    "auth.display_name_address",
                    Severity.HIGH,
                    f"Display name shows address at {shown}, but the sender is {from_addr.address}",
                    (ref_header("From"),),
                )
            )

            break

    for addr in h.reply_to:
        if addr.domain and _reg(addr.domain) != from_reg:
            findings.append(
                Finding(
                    "auth.reply_to_mismatch",
                    Severity.MEDIUM,
                    f"Reply-To domain {addr.domain} differs from From domain {from_addr.domain}",
                    (ref_header("Reply-To"), ref_header("From")),
                )
            )

    for addr in h.sender:
        if addr.domain and _reg(addr.domain) != from_reg:
            findings.append(
                Finding(
                    "auth.sender_mismatch",
                    Severity.LOW,
                    f"Sender domain {addr.domain} differs from From domain {from_addr.domain}",
                    (ref_header("Sender"), ref_header("From")),
                )
            )

    rp = h.return_path

    if rp and "@" in rp:
        rp_domain = rp.rpartition("@")[2]

        if _reg(rp_domain) != from_reg:
            findings.append(
                Finding(
                    "auth.return_path_mismatch",
                    Severity.LOW,
                    f"Return-Path domain {rp_domain} differs from From domain {from_addr.domain}",
                    (ref_header("Return-Path"), ref_header("From")),
                )
            )

    return findings


def check_auth(parsed: ParsedEmail) -> list[Finding]:
    """Check Authentication-Results and ARC-Authentication-Results headers."""

    return _verdict_findings(parsed) + _mismatch_findings(parsed)
