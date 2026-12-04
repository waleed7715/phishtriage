"""Tests for QR decoding and its integration with attachments and URL extraction."""

import io
import struct
import zlib
from email.message import EmailMessage

import segno
from hypothesis import given, settings
from hypothesis import strategies as st
from PIL import Image

from phishtriage.parse.attachments import collect_attachments
from phishtriage.parse.intake import load_message
from phishtriage.parse.limits import DEFAULT_LIMITS, ParseLimits
from phishtriage.parse.qr import decode_qr
from phishtriage.parse.urls import extract_urls

URL = "https://evil.test/login"

# ---------- builders ----------


def _qr_png(text: str) -> bytes:
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="png", scale=6, border=4)
    return buf.getvalue()


def _convert(png: bytes, fmt: str) -> bytes:
    with Image.open(io.BytesIO(png)) as img:
        out = io.BytesIO()
        img.convert("RGB").save(out, format=fmt)
        return out.getvalue()


def _side_by_side(*pngs: bytes) -> bytes:
    images = [Image.open(io.BytesIO(p)).convert("L") for p in pngs]
    canvas = Image.new("L", (sum(i.width for i in images), max(i.height for i in images)), 255)
    x = 0
    for img in images:
        canvas.paste(img, (x, 0))
        x += img.width
    out = io.BytesIO()
    canvas.save(out, format="PNG")
    return out.getvalue()


def _png_header_only(width: int, height: int) -> bytes:
    """A PNG that declares huge dimensions but carries no pixel data."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    return (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(ihdr))
        + chunk
        + struct.pack(">I", zlib.crc32(chunk))
    )


def _email_with_images(*images: bytes) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "mallory@evil.test"
    msg["Subject"] = "Scan to verify"
    msg.set_content("Scan the code to keep your account active.")
    for i, data in enumerate(images):
        msg.add_attachment(data, maintype="image", subtype="png", filename=f"code{i}.png")
    parsed, _ = load_message(bytes(msg))
    return parsed


# ---------- decode_qr ----------


def test_decodes_png() -> None:
    assert decode_qr(_qr_png(URL), DEFAULT_LIMITS) == (URL,)


def test_decodes_jpeg_and_gif() -> None:
    png = _qr_png(URL)
    assert decode_qr(_convert(png, "JPEG"), DEFAULT_LIMITS) == (URL,)
    assert decode_qr(_convert(png, "GIF"), DEFAULT_LIMITS) == (URL,)


def test_multiple_codes_in_one_image() -> None:
    image = _side_by_side(_qr_png("https://a.test/1"), _qr_png("https://b.test/2"))
    assert set(decode_qr(image, DEFAULT_LIMITS)) == {"https://a.test/1", "https://b.test/2"}


def test_image_without_a_code() -> None:
    blank = io.BytesIO()
    Image.new("L", (200, 200), 255).save(blank, format="PNG")
    assert decode_qr(blank.getvalue(), DEFAULT_LIMITS) == ()


def test_not_an_image() -> None:
    assert decode_qr(b"definitely not an image", DEFAULT_LIMITS) == ()


def test_pixel_limit_is_checked_before_decoding() -> None:
    assert decode_qr(_qr_png(URL), ParseLimits(max_image_pixels=100)) == ()


def test_decompression_bomb_header_is_rejected() -> None:
    assert decode_qr(_png_header_only(100_000, 100_000), DEFAULT_LIMITS) == ()


def test_control_characters_are_removed() -> None:
    assert decode_qr(_qr_png("https://evil.test/a\x00b"), DEFAULT_LIMITS) == (
        "https://evil.test/ab",
    )


# ---------- integration ----------


def test_attachment_records_qr_text() -> None:
    (att,) = collect_attachments(_email_with_images(_qr_png(URL)))
    assert att.qr_texts == (URL,)


def test_non_image_attachment_has_no_qr_texts() -> None:
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("x")
    msg.add_attachment(b"%PDF-1.7\n", maintype="application", subtype="pdf", filename="a.pdf")
    parsed, _ = load_message(bytes(msg))
    (att,) = collect_attachments(parsed)
    assert att.qr_texts == ()


def test_scanning_stops_at_max_qr_images() -> None:
    images = [_qr_png(f"https://h{i}.test/") for i in range(3)]
    atts = collect_attachments(_email_with_images(*images), ParseLimits(max_qr_images=2))
    assert [bool(a.qr_texts) for a in atts] == [True, True, False]


def test_extract_urls_accepts_qr_payloads() -> None:
    urls = extract_urls([], [], qr=[URL, "WIFI:S:office;T:WPA;P:secret;;"])
    assert len(urls) == 1
    assert urls[0].source == "qr"
    assert urls[0].url == URL


def test_text_and_html_urls_win_dedupe_over_qr() -> None:
    (u,) = extract_urls([f"go to {URL}"], [], qr=[URL])
    assert u.source == "text"


# ---------- property ----------


@settings(max_examples=200)
@given(st.binary(max_size=4096))
def test_decode_qr_never_raises(data: bytes) -> None:
    assert isinstance(decode_qr(data, DEFAULT_LIMITS), tuple)


def test_qr_in_large_image_still_decodes() -> None:
    qr = (
        Image.open(io.BytesIO(_qr_png(URL)))
        .convert("L")
        .resize((800, 800), Image.Resampling.NEAREST)
    )
    canvas = Image.new("L", (5000, 4000), 255)
    canvas.paste(qr, (100, 100))
    out = io.BytesIO()
    canvas.save(out, format="PNG")
    assert decode_qr(out.getvalue(), DEFAULT_LIMITS) == (URL,)
