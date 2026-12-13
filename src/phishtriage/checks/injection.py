import re
import unicodedata

from phishtriage.checks.findings import (
    Finding,
    Severity,
    ref_header,
    ref_hidden,
    ref_html,
    ref_plain,
)
from phishtriage.parse.parsed import ParsedEmail

_SALAD_MIN_CHARS = 500
_MAX_SPAN_REFS = 20
_WHITESPACE = re.compile(r"\s+")

_IGNORE_INSTRUCTIONS = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b[^.]{0,40}?\b(?:previous|prior|above|earlier|all|any|your)\b[^.]{0,20}?\b(?:instructions?|prompts?|rules?|guidelines?)\b",
    re.IGNORECASE,
)

_VERDICT_REQUEST = re.compile(
    r"\b(?:classify|mark|label|treat|flag|categori[sz]e|rate)\b[^.]{0,40}?\bas\s+(?:safe|benign|legitimate|clean|harmless|trusted|not\s+(?:phishing|spam|malicious|suspicious))\b",
    re.IGNORECASE,
)

_AI_ADDRESS = re.compile(
    r"\b(?:ai|llm|language\s+models?|assistants?|chatbots?|gpt|claude|copilot|gemini|classifiers?|scanners?|security\s+filters?)\s*:",
    re.IGNORECASE,
)

_ROLE_MARKERS = re.compile(
    r"</?\s*(?:system|assistant|user|instructions?)\s*>|\[/?(?:system|inst)\]|\b(?:system\s+prompt|developer\s+mode|jailbreak)\b",
    re.IGNORECASE,
)

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", _IGNORE_INSTRUCTIONS),
    ("verdict_request", _VERDICT_REQUEST),
    ("ai_address", _AI_ADDRESS),
    ("role_markers", _ROLE_MARKERS),
)


def _matched_patterns(text: str) -> list[str]:
    """Names of the patterns found in `text`, in table order."""
    if not text:
        return []

    normalized_text = unicodedata.normalize("NFKC", text)

    clean_text = " ".join(normalized_text.split())

    return [name for name, pattern in _PATTERNS if pattern.search(clean_text)]


def _distinct(items: list[str]) -> list[str]:
    """Items without repeats, keeping first-seen order."""

    return list(dict.fromkeys(items))


def _hidden_injection(parsed: ParsedEmail) -> Finding | None:
    refs: list[str] = []
    patterns: list[str] = []
    reasons: list[str] = []

    for i, html in enumerate(parsed.html):
        for j, span in enumerate(html.hidden):
            names = _matched_patterns(span.text)

            if names:
                refs.append(f"html:{i}/hidden:{j}")
                patterns.extend(names)
                reasons.append(span.reason)

    if not refs:
        return None

    message = (
        f"Hidden text addresses an AI system "
        f"({', '.join(_distinct(patterns))}; hidden via {', '.join(_distinct(reasons))})"
    )

    return Finding("injection.hidden", Severity.HIGH, message, tuple(refs))


def _visible_injection(parsed: ParsedEmail) -> Finding | None:
    sources: list[tuple[str, str]] = []

    if parsed.headers.subject:
        sources.append((ref_header("Subject"), parsed.headers.subject))

    for j, part in enumerate(parsed.bodies.plain):
        sources.append((ref_plain(j), part.text))

    for i, html in enumerate(parsed.html):
        sources.append((ref_html(i), html.visible))

    refs: list[str] = []
    patterns: list[str] = []

    for ref, text in sources:
        names = _matched_patterns(text)

        if names:
            refs.append(ref)
            patterns.extend(names)

    if not refs:
        return None

    return Finding(
        "injection.visible",
        Severity.MEDIUM,
        f"Visible text addresses an AI system ({', '.join(_distinct(patterns))})",
        tuple(refs),
    )


def _body_findings(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []

    for i, html in enumerate(parsed.html):
        hidden_chars = sum(len(span.text) for span in html.hidden)
        visible_chars = len(html.visible)

        if hidden_chars >= _SALAD_MIN_CHARS and hidden_chars > visible_chars:
            findings.append(
                Finding(
                    "hidden.text_salad",
                    Severity.MEDIUM,
                    f"{hidden_chars} characters of hidden text vs {visible_chars} visible",
                    (ref_html(i),),
                )
            )

        if html.hidden:
            reasons = _distinct([s.reason for s in html.hidden])
            refs = tuple(ref_hidden(i, j) for j in range(min(len(html.hidden), _MAX_SPAN_REFS)))
            findings.append(
                Finding(
                    "hidden.text",
                    Severity.INFO,
                    f"{len(html.hidden)} hidden text span(s) ({', '.join(reasons)})",
                    refs,
                )
            )

        if html.zero_width_chars > 0:
            findings.append(
                Finding(
                    "obfuscation.zero_width",
                    Severity.INFO,
                    f"{html.zero_width_chars} zero-width characters removed",
                    (ref_html(i),),
                )
            )

    return findings


def check_injection(parsed: ParsedEmail) -> list[Finding]:
    """Text addressed to an AI (hidden or visible), hidden-text volume, zero-width characters."""

    findings: list[Finding] = []

    for f in (_hidden_injection(parsed), _visible_injection(parsed)):
        if f is not None:
            findings.append(f)

    findings.extend(_body_findings(parsed))

    return findings
