import hashlib
from dataclasses import dataclass

from phishtriage.parse.attachments import Attachment, collect_attachments
from phishtriage.parse.bodies import Bodies, collect_bodies
from phishtriage.parse.errors import ParseError
from phishtriage.parse.headers import HeaderInfo, extract_headers
from phishtriage.parse.html_text import HtmlText, split_html
from phishtriage.parse.intake import MimeStats, load_message
from phishtriage.parse.limits import DEFAULT_LIMITS, ParseLimits
from phishtriage.parse.unwrap import unwrap_report
from phishtriage.parse.urls import ExtractedUrl, extract_urls


@dataclass(frozen=True, slots=True)
class ParsedEmail:
    """Represents a parsed email with its components."""

    sha256: str
    size: int
    mime: MimeStats
    unwrap_layers: int
    unwrap_candidates: int
    reporter: str | None
    wrapper_subject: str | None
    headers: HeaderInfo
    bodies: Bodies
    html: tuple[HtmlText, ...]
    attachments: tuple[Attachment, ...]
    urls: tuple[ExtractedUrl, ...]


def _parse(raw: bytes, limits: ParseLimits, unwrap: bool) -> ParsedEmail:
    """Shared pipeline for both entry points. Only ParseError escapes."""

    msg, stats = load_message(raw, limits)

    if unwrap:
        u = unwrap_report(msg, limits)
        target = u.message
        layers = u.layers
        candidates = u.candidates
        reporter = u.reporter
        wrapper_subject = u.wrapper_subject

    else:
        target = msg
        layers = 0
        candidates = 0
        reporter = None
        wrapper_subject = None

    try:
        headers = extract_headers(target, limits)

        bodies = collect_bodies(target, limits)

        html = tuple(split_html(part.text, limits.max_text_chars) for part in bodies.html)

        attachments = collect_attachments(target, limits)

        plain_texts = [part.text for part in bodies.plain]

        html_texts = [part.text for part in bodies.html]

        qr_texts = [t for att in attachments for t in att.qr_texts]

        urls = extract_urls(plain_texts, html_texts, limits, qr=qr_texts)

    except ParseError:
        raise
    except MemoryError:
        raise
    except Exception as e:
        raise ParseError(type(e).__name__) from e

    return ParsedEmail(
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        mime=stats,
        unwrap_layers=layers,
        unwrap_candidates=candidates,
        reporter=reporter,
        wrapper_subject=wrapper_subject,
        headers=headers,
        bodies=bodies,
        html=html,
        attachments=attachments,
        urls=urls,
    )


def parse_email(raw: bytes, limits: ParseLimits = DEFAULT_LIMITS) -> ParsedEmail:
    """Parse an email submitted directly: analyze it exactly as received."""

    return _parse(raw, limits, unwrap=False)


def parse_reported_email(raw: bytes, limits: ParseLimits = DEFAULT_LIMITS) -> ParsedEmail:
    """Parse a user's report: analyze the attached original email, if there is exactly one."""

    return _parse(raw, limits, unwrap=True)
