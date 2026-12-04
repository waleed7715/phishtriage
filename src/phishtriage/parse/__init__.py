"""Hostile-input .eml parser: bytes in, ParsedEmail out."""

from phishtriage.parse.errors import ParseError
from phishtriage.parse.limits import DEFAULT_LIMITS, ParseLimits
from phishtriage.parse.parsed import ParsedEmail, parse_email, parse_reported_email
from phishtriage.parse.sandbox import run_sandboxed

__all__ = [
    "DEFAULT_LIMITS",
    "ParseError",
    "ParseLimits",
    "ParsedEmail",
    "parse_email",
    "parse_reported_email",
    "run_sandboxed",
]
