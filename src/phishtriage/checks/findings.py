import re
from dataclasses import dataclass
from enum import IntEnum

_CODE_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")


class Severity(IntEnum):
    """Severity levels for findings."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Finding:
    """A finding in the phishing triage process."""

    code: str
    severity: Severity
    message: str
    refs: tuple[str, ...] = ()
    id: str = ""

    def __post_init__(self) -> None:
        if not _CODE_RE.fullmatch(self.code):
            raise ValueError(f"Invalid finding code: {self.code!r}")


def ref_header(name: str) -> str:
    """Generate a reference header for a given name."""
    return f"header:{name.lower()}"


def ref_url(index: int) -> str:
    """Generate a reference URL for a given index."""
    return f"url:{index}"


def ref_attachment(index: int) -> str:
    """Generate a reference attachment for a given index."""
    return f"attachment:{index}"


def ref_received(index: int) -> str:
    """Generate a reference received for a given index."""
    return f"received:{index}"


def ref_hidden(html_index: int, span_index: int) -> str:
    """Generate a reference for a hidden element in HTML."""
    return f"html:{html_index}/hidden:{span_index}"


def ref_html(index: int) -> str:
    """Generate a reference for an HTML element."""
    return f"html:{index}"


def ref_plain(index: int) -> str:
    """Generate a reference for a plain text element."""
    return f"plain:{index}"
