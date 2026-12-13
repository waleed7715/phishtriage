import re
from collections.abc import Sequence
from dataclasses import dataclass

_ARC_INSTANCE_RE = re.compile(r"i=(\d+)", re.IGNORECASE)
_METHOD_RE = re.compile(r"([a-z0-9][a-z0-9_-]*)(?:/\d+)?=([a-z0-9_-]+)", re.IGNORECASE)
_PROP_RE = re.compile(r"([a-z]+\.[a-z0-9_-]+)=(.+)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class AuthResult:
    method: str
    result: str
    props: tuple[tuple[str, str], ...]
    authserv_id: str
    header_index: int
    instance: int | None

    def prop(self, name: str) -> str | None:
        """First value of property `name` (e.g. "header.from"), or None."""

        wanted = name.lower()

        for k, v in self.props:
            if k.lower() == wanted:
                return v

        return None


def _strip_comments(text: str) -> str:
    """Drop (comments), including nested ones. Unbalanced parens never raise."""

    out: list[str] = []
    depth = 0

    for ch in text:
        if ch == "(":
            depth += 1
        if ch == ")":
            depth = max(depth - 1, 0)
        if depth == 0:
            out.append(ch)

    return "".join(out)


def _parse_result(segment: str) -> tuple[str, str, tuple[tuple[str, str], ...]] | None:

    tokens = segment.split()

    if not tokens:
        return None

    m = _METHOD_RE.fullmatch(tokens[0])

    if not m:
        return None

    method, result = m.group(1).lower(), m.group(2).lower()

    props: list[tuple[str, str]] = []

    for token in tokens[1:]:
        p = _PROP_RE.fullmatch(token)

        if not p:
            continue

        key = p.group(1).lower()
        value = p.group(2).strip('"').lower()

        props.append((key, value))

    return method, result, tuple(props)


def _split_header(value: str) -> tuple[int | None, str, list[str]]:

    segments = [s.strip() for s in _strip_comments(value).split(";")]
    segments = [s for s in segments if s]  # drop empties (";;;" → [])

    if not segments:
        return None, "", []

    instance: int | None = None

    m = _ARC_INSTANCE_RE.fullmatch(segments[0])

    if m:
        instance = int(m.group(1))
        segments = segments[1:]

    if not segments:
        return instance, "", []

    first_token = segments[0].split()[0]

    if "=" in first_token:
        authserv_id = ""
    else:
        authserv_id = first_token.lower()
        segments = segments[1:]

    return instance, authserv_id, segments


def parse_auth_results(values: Sequence[str], max_results: int = 50) -> tuple[AuthResult, ...]:
    """Parse Authentication-Results (or ARC-Authentication-Results) header values. Never raises."""

    results: list[AuthResult] = []

    for header_index, value in enumerate(values):
        instance, authserv_id, segments = _split_header(value)

        for segment in segments:
            if segment.lower() == "none":
                continue

            parsed = _parse_result(segment)

            if parsed is None:
                continue

            method, result, props = parsed

            results.append(AuthResult(method, result, props, authserv_id, header_index, instance))

            if len(results) >= max_results:
                return tuple(results)

    return tuple(results)
