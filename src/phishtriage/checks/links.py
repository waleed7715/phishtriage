import ipaddress
import re
from urllib.parse import urlsplit

from phishtriage.checks.findings import Finding, Severity, ref_url
from phishtriage.parse.domains import domain_info
from phishtriage.parse.parsed import ParsedEmail
from phishtriage.parse.urls import ExtractedUrl

_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "t.ly",
        "tiny.cc",
        "s.id",
    }
)
_ANCHOR_DOMAIN_RE = re.compile(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)


def _reg(host: str) -> str:
    """Registrable domain, or the lowercased host for IPs and unknown suffixes."""
    return domain_info(host).registrable or host.lower()


def _anchor_domain(text: str | None) -> str | None:
    """First domain in the link text that has a registrable part, lowercased; else None."""

    if not text:
        return None

    for m in _ANCHOR_DOMAIN_RE.finditer(text):
        d = m.group(1).lower()
        if domain_info(d).registrable is not None:
            return d

    return None


def _port(url: str) -> int | None:
    """Explicit port of a normalized URL, or None (normalize_url already dropped defaults)."""

    try:
        return urlsplit(url).port
    except ValueError:
        return None


def _url_findings(u: ExtractedUrl) -> list[tuple[str, Severity, str]]:
    """Every (code, severity, message) that applies to one URL. No refs yet."""

    findings: list[tuple[str, Severity, str]] = []

    link_reg = _reg(u.host)
    shown = _anchor_domain(u.anchor_text) if u.source == "html_href" else None

    if shown is not None and _reg(shown) != link_reg:
        findings.append(
            (
                "link.anchor_mismatch",
                Severity.HIGH,
                f"Link text shows {_reg(shown)} but goes to {link_reg}",
            )
        )

    if u.has_userinfo:
        findings.append(
            (
                "link.userinfo",
                Severity.HIGH,
                f"Link uses user@host trick, it really goes to {u.url}",
            )
        )

    if u.source == "html_form":
        findings.append(
            (
                "link.form",
                Severity.HIGH,
                f"Email contains a form that submits to {u.url}",
            )
        )

    is_ip_address = False

    try:
        ipaddress.ip_address(u.host)
        is_ip_address = True
    except ValueError:
        pass

    if is_ip_address:
        findings.append(
            (
                "link.ip_host",
                Severity.MEDIUM,
                f"Link goes to a raw IP address: {u.url}",
            )
        )

    if u.source == "html_meta_refresh":
        findings.append(
            (
                "link.meta_refresh",
                Severity.MEDIUM,
                f"HTML auto-redirects to {u.url}",
            )
        )

    if u.source == "qr":
        findings.append(
            (
                "link.qr_code",
                Severity.MEDIUM,
                f"QR code is an image links to {u.url}",
            )
        )

    if link_reg in _SHORTENERS:
        findings.append(
            (
                "link.shortener",
                Severity.LOW,
                f"Shortened link via {u.url} hides its destination",
            )
        )

    port = _port(u.url)

    if port is not None:
        findings.append(
            (
                "link.nonstandard_port",
                Severity.LOW,
                f"Link uses port {port} on {u.host}",
            )
        )

    if u.wrapper == "proofpoint_v3_unresolved":
        findings.append(
            (
                "link.wrapper_unresolved",
                Severity.LOW,
                "Protected link could not be decoded",
            )
        )

    if u.wrapper is not None and u.wrapper != "proofpoint_v3_unresolved":
        findings.append(
            (
                "link.wrapped",
                Severity.INFO,
                f"Link was rewritten by a security gateway ({u.wrapper})",
            )
        )

    return findings


def check_links(parsed: ParsedEmail) -> list[Finding]:

    groups: dict[tuple[str, str], tuple[Severity, str, list[str]]] = {}
    wrapped_refs: list[str] = []
    wrappers: list[str] = []  # distinct wrapper names, in order

    for i, u in enumerate(parsed.urls):
        for code, severity, message in _url_findings(u):
            if code == "link.wrapped":
                wrapped_refs.append(ref_url(i))

                if u.wrapper is not None and u.wrapper not in wrappers:
                    wrappers.append(u.wrapper)

                continue

            key = (code, u.host)

            if key not in groups:
                groups[key] = (severity, message, [])

            groups[key][2].append(ref_url(i))

    findings = [
        Finding(code, sev, msg, tuple(refs)) for (code, _), (sev, msg, refs) in groups.items()
    ]

    if wrapped_refs:
        findings.append(
            Finding(
                "link.wrapped",
                Severity.INFO,
                f"{len(wrapped_refs)} links rewritten by security gateway ({', '.join(wrappers)})",
                tuple(wrapped_refs),
            )
        )

    return findings
