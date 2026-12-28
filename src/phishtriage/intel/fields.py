def text_field(value: object, limit: int = 200) -> str | None:
    """A non-empty string, stripped and cut to `limit`; None for anything else."""

    if isinstance(value, str):
        value = value.strip()

        if value:
            return value[:limit]

    return None


def strings_list(value: object, limit: int = 10) -> list[str]:
    """Distinct non-empty strings from a list, in order, each cut to 200 chars, at most `limit`."""

    if isinstance(value, list):
        seen: set[str] = set()
        result: list[str] = []

        for item in value:
            text = text_field(item)

            if text and text not in seen:
                seen.add(text)
                result.append(text)

                if len(result) >= limit:
                    break

        return result

    return []


def int_field(value: object) -> int | None:
    """An int, or None for anything else."""

    if isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value

    if isinstance(value, (str, bytes, bytearray)):
        try:
            return int(value)
        except (ValueError, OverflowError):
            return None

    return None
