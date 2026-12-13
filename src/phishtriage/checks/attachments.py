from phishtriage.checks.findings import Finding, Severity, ref_attachment
from phishtriage.parse.attachments import Attachment
from phishtriage.parse.parsed import ParsedEmail

_EXECUTABLE: frozenset[str] = frozenset(
    {
        "exe",
        "scr",
        "com",
        "pif",
        "cpl",
        "msi",
        "msp",
        "dll",
        "appx",
        "msix",
        "appref-ms",
    }
)

_SCRIPT: frozenset[str] = frozenset(
    {
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "jar",
        "reg",
        "msc",
        "scf",
        "sct",
        "inf",
        "xll",
        "iqy",
        "slk",
    }
)

_SHORTCUTS: frozenset[str] = frozenset(
    {
        "lnk",
        "url",
    }
)

_DISK_IMAGE: frozenset[str] = frozenset(
    {
        "iso",
        "img",
        "vhd",
        "vhdx",
    }
)

_HTML: frozenset[str] = frozenset(
    {
        "htm",
        "html",
        "shtml",
        "xhtml",
        "svg",
    }
)

_MACRO: frozenset[str] = frozenset(
    {
        "docm",
        "xlsm",
        "pptm",
        "dotm",
        "xltm",
        "xlam",
        "ppam",
    }
)

_RISKY_DETECTED: frozenset[str] = frozenset(
    {
        "pe",
        "elf",
        "lnk",
    }
)


def _shown(att: Attachment) -> str:
    """The filename for messages: truncated to 60 chars and quoted"""

    if not att.filename:
        return "an unnamed attachment"

    return repr(att.filename[:60])


def _ext(name: str) -> str:
    """Lowercased extension of a file name ('' if none). Uses the part after the last '/'."""

    if not name or "." not in name[1:]:
        return ""

    return name.rsplit(".", 1)[-1].lower()


def _attachment_findings(att: Attachment) -> list[tuple[str, Severity, str]]:
    """Every (code, severity, message) for one attachment. One `if` per rules-table row."""

    findings: list[tuple[str, Severity, str]] = []

    ext = _ext(att.filename) if att.filename else ""

    if (
        ext in _EXECUTABLE
        or ext in _SCRIPT
        or ext in _SHORTCUTS
        or att.detected_type in _RISKY_DETECTED
    ):
        findings.append(
            (
                "attachment.risky_type",
                Severity.HIGH,
                f"{_shown(att)} is a risky attachment type",
            )
        )

    if ext in _DISK_IMAGE or att.detected_type == "iso":
        findings.append(
            (
                "attachment.disk_image",
                Severity.HIGH,
                f"{_shown(att)} is a disk image, which may contain malware",
            )
        )

    if att.double_extension:
        findings.append(
            (
                "attachment.double_extension",
                Severity.HIGH,
                f"{_shown(att)} has a double extension, which may be a disguise",
            )
        )

    if att.bidi_override:
        findings.append(
            (
                "attachment.bidi_override",
                Severity.HIGH,
                f"{_shown(att)} has a bidirectional override character, which may be a disguise",
            )
        )

    if att.archive_members:
        for member in att.archive_members:
            name = member.name.rsplit("/", 1)[-1]
            member_ext = _ext(name)

            if (
                member_ext in _EXECUTABLE
                or member_ext in _SCRIPT
                or member_ext in _SHORTCUTS
                or member_ext in _DISK_IMAGE
            ):
                findings.append(
                    (
                        "attachment.archive_risky_member",
                        Severity.HIGH,
                        f"{_shown(att)} contains {name!r}, which is a risky attachment type",
                    )
                )

                break

    if att.extension_mismatch:
        severity = (
            Severity.HIGH
            if att.detected_type in _RISKY_DETECTED or att.detected_type == "html"
            else Severity.MEDIUM
        )

        findings.append(
            (
                "attachment.extension_mismatch",
                severity,
                f"{_shown(att)} is really a {att.detected_type} file",
            )
        )

    if ext in _HTML or att.detected_type == "html":
        findings.append(
            (
                "attachment.html",
                Severity.MEDIUM,
                f"{_shown(att)} is an HTML attachment, which may be a phishing page",
            )
        )

    if ext in _MACRO:
        findings.append(
            (
                "attachment.macro_enabled",
                Severity.MEDIUM,
                f"{_shown(att)} is a macro-enabled Office document, which may contain malware",
            )
        )

    if att.archive_encrypted:
        findings.append(
            (
                "attachment.encrypted_archive",
                Severity.MEDIUM,
                f"{_shown(att)} is an encrypted archive, which may contain malware",
            )
        )

    if att.archive_error == "too_large_uncompressed":
        findings.append(
            (
                "attachment.archive_bomb",
                Severity.MEDIUM,
                f"{_shown(att)} is a corrupted archive, which may contain malware",
            )
        )

    if att.archive_error in ("bad_archive", "too_many_members"):
        findings.append(
            (
                "attachment.archive_unreadable",
                Severity.LOW,
                f"{_shown(att)} is a corrupted archive, which may contain malware",
            )
        )

    return findings


def check_attachments(parsed: ParsedEmail) -> list[Finding]:
    """Dangerous attachment types, disguises, and risky archive contents."""

    findings: list[Finding] = []

    for i, att in enumerate(parsed.attachments):
        for code, severity, message in _attachment_findings(att):
            findings.append(Finding(code, severity, message, (ref_attachment(i),)))

    return findings
