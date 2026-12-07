"""Tests for check_attachments."""

import io
import zipfile
from email.message import EmailMessage

import pytest

from phishtriage.checks.attachments import check_attachments
from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.runner import DEFAULT_CHECKS
from phishtriage.parse import ParseLimits, parse_email

PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
PE = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
ISO = b"\x00" * 32769 + b"CD001" + b"\x00" * 100


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _mark_encrypted(data: bytes) -> bytes:
    buf = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        buf[buf.find(signature) + offset] |= 0x01
    return bytes(buf)


def _check(
    *attachments: tuple[bytes, str | None], limits: ParseLimits | None = None
) -> list[Finding]:
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Subject"] = "files"
    msg.set_content("see attached")
    for data, name in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    parsed = parse_email(bytes(msg), limits) if limits else parse_email(bytes(msg))
    return check_attachments(parsed)


def _codes(findings: list[Finding]) -> set[str]:
    return {f.code for f in findings}


def _one(findings: list[Finding], code: str) -> Finding:
    (f,) = [f for f in findings if f.code == code]
    return f


# ---------- clean ----------


def test_ordinary_pdf_has_no_findings() -> None:
    assert _check((PDF, "invoice.pdf")) == []


def test_no_attachments_no_findings() -> None:
    assert _check() == []


def test_registered_as_a_default_check() -> None:
    assert check_attachments in DEFAULT_CHECKS


# ---------- risky types ----------


@pytest.mark.parametrize(
    ("data", "name"),
    [(PE, "setup.exe"), (b"WScript.Echo 1", "update.js"), (b"x", "invoice.lnk"), (b"x", "run.ps1")],
)
def test_risky_types(data: bytes, name: str) -> None:
    f = _one(_check((data, name)), "attachment.risky_type")
    assert f.severity is Severity.HIGH
    assert repr(name) in f.message
    assert f.refs == ("attachment:0",)


def test_executable_disguised_as_pdf() -> None:
    findings = _check((PE, "invoice.pdf"))
    assert _one(findings, "attachment.extension_mismatch").severity is Severity.HIGH
    assert "attachment.risky_type" in _codes(findings)  # detected type alone makes it risky


def test_harmless_mismatch_is_medium() -> None:
    assert (
        _one(_check((PNG, "photo.pdf")), "attachment.extension_mismatch").severity
        is Severity.MEDIUM
    )


def test_disk_image() -> None:
    assert _one(_check((ISO, "invoice.iso")), "attachment.disk_image").severity is Severity.HIGH


def test_html_attachment() -> None:
    page = b"<!DOCTYPE html><html><body><form>password</form></body></html>"
    assert _one(_check((page, "statement.html")), "attachment.html").severity is Severity.MEDIUM


def test_macro_enabled_office_file() -> None:
    findings = _check((_zip({"[Content_Types].xml": b"<x/>"}), "report.xlsm"))
    assert _one(findings, "attachment.macro_enabled").severity is Severity.MEDIUM
    assert "attachment.extension_mismatch" not in _codes(findings)  # xlsm is a valid zip extension


# ---------- filename tricks ----------


def test_double_extension() -> None:
    findings = _check((PE, "invoice.pdf.exe"))
    assert _one(findings, "attachment.double_extension").severity is Severity.HIGH
    assert "attachment.risky_type" in _codes(findings)


def test_right_to_left_override() -> None:
    assert (
        _one(_check((PE, "invoice\u202efdp.exe")), "attachment.bidi_override").severity
        is Severity.HIGH
    )


def test_unnamed_attachment_message() -> None:
    f = _one(_check((PE, None)), "attachment.risky_type")
    assert "unnamed" in f.message


def test_long_filename_is_truncated_in_messages() -> None:
    f = _one(_check((PE, "a" * 200 + ".exe")), "attachment.risky_type")
    assert len(f.message) < 120


# ---------- archives ----------


def test_archive_with_risky_member() -> None:
    f = _one(
        _check((_zip({"readme.txt": b"hi", "payload.exe": PE, "b.js": b"x"}), "docs.zip")),
        "attachment.archive_risky_member",
    )
    assert f.severity is Severity.HIGH
    assert "payload.exe" in f.message  # the first risky member


def test_risky_member_inside_a_folder() -> None:
    findings = _check((_zip({"docs/2026/invoice.js": b"x"}), "docs.zip"))
    assert "attachment.archive_risky_member" in _codes(findings)


def test_archive_of_documents_is_fine() -> None:
    assert _check((_zip({"a.pdf": PDF, "b.docx": b"x", ".bashrc": b"x"}), "docs.zip")) == []


def test_encrypted_archive() -> None:
    data = _mark_encrypted(_zip({"invoice.pdf": PDF}))
    assert (
        _one(_check((data, "invoice.zip")), "attachment.encrypted_archive").severity
        is Severity.MEDIUM
    )


def test_zip_bomb() -> None:
    data = _zip({"zeros.bin": b"\x00" * 10_000})
    findings = _check((data, "bomb.zip"), limits=ParseLimits(max_archive_uncompressed_bytes=1000))
    assert _one(findings, "attachment.archive_bomb").severity is Severity.MEDIUM


def test_corrupt_archive() -> None:
    f = _one(
        _check((b"PK\x03\x04" + b"garbage" * 10, "broken.zip")), "attachment.archive_unreadable"
    )
    assert f.severity is Severity.LOW


# ---------- refs ----------


def test_each_attachment_has_its_own_ref() -> None:
    findings = _check((PDF, "ok.pdf"), (PE, "setup.exe"))
    assert _one(findings, "attachment.risky_type").refs == ("attachment:1",)
