import io
import unicodedata
import warnings

from PIL import Image
from zxingcpp import zxingcpp

from phishtriage.parse.limits import ParseLimits

_QR_ONLY = zxingcpp.barcode_formats_from_str("QRCode")


def decode_qr(data: bytes, limits: ParseLimits) -> tuple[str, ...]:
    """Decode QR codes from image data.

    Args:
        data: The image data to decode.
        limits: The parsing limits to enforce.
    Returns:
        A tuple of decoded QR code strings.
    """

    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.width * img.height > limits.max_image_pixels:
                return ()

            side = limits.max_qr_image_side
            img.draft("L", (side, side))

            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                gray = img.convert("L")

            gray.thumbnail((side, side))

            qr_codes = zxingcpp.read_barcodes(gray, formats=_QR_ONLY)

            results = []

            for code in qr_codes:
                if not code.valid:
                    continue

                raw = code.bytes.decode("utf-8", "replace")
                text = "".join(ch for ch in raw if unicodedata.category(ch) != "Cc").strip()

                text = text[: limits.max_header_value_chars]

                if text and text not in results:
                    results.append(text)

            return tuple(results)

    except MemoryError:
        raise
    except Exception:
        return ()
