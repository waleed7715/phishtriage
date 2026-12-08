import contextlib
import re
from urllib.parse import urlsplit

import idna

from phishtriage.checks.brands import BRANDS, Brand
from phishtriage.checks.findings import Finding, Severity, ref_header, ref_url
from phishtriage.parse.domains import domain_info
from phishtriage.parse.parsed import ParsedEmail

_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0458": "j",
        "\u0455": "s",
        "\u0501": "d",
        "\u04cf": "l",
        "\u04bb": "h",
        "\u051b": "q",
        "\u051d": "w",
        # Greek
        "\u03bf": "o",
        "\u03b1": "a",
        "\u03bd": "v",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03b9": "i",
        "\u03ba": "k",
    }
)

CHAR_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "i": "l",
    }
)


def _skeleton(label: str) -> str:
    label = label.lower()
    label = label.translate(_CONFUSABLES)

    label = label.replace("rn", "m")
    label = label.replace("vv", "w")

    label = label.translate(CHAR_MAP)
    label = label.replace("-", "")

    return label


_BRAND_LABELS: tuple[tuple[str, str, Brand], ...] = tuple(
    (label, _skeleton(label), brand)
    for brand in BRANDS
    for domain in brand.domains
    for label in [domain.split(".")[0]]
)

_BRAND_DOMAIN_PATTERNS: tuple[tuple[re.Pattern[str], Brand], ...] = tuple(
    (re.compile(rf"(?<![a-z0-9-]){re.escape(domain)}(?![a-z0-9])"), brand)
    for brand in BRANDS
    for domain in brand.domains
)

_KEYWORDS: tuple[tuple[str, Brand], ...] = tuple(
    (_skeleton(k), brand) for brand in BRANDS for k in brand.keywords
)

_LEGIT: frozenset[str] = frozenset(d for brand in BRANDS for d in brand.domains)

_TOKEN_SPLIT = re.compile(r"[.-]")

_NAME_TOKEN_SPLIT = re.compile(r"[\W_]+")


def _display_name_finding(parsed: ParsedEmail) -> Finding | None:
    """Brand named in the From display name while the sender domain isn't that brand's."""

    from_ = parsed.headers.from_

    if not from_ or not from_[0].display_name:
        return None

    addr = from_[0]

    sender_reg = domain_info(addr.domain).registrable if addr.domain else None

    for token in _NAME_TOKEN_SPLIT.split(addr.display_name):
        if not token:
            continue

        token_skel = _skeleton(token)

        for kw_skel, brand in _KEYWORDS:
            if token_skel != kw_skel:
                continue

            if sender_reg in brand.domains:
                return None

            homograph = not token.isascii()

            code, severity = (
                ("lookalike.display_name_homograph", Severity.HIGH)
                if homograph
                else ("lookalike.display_name_brand", Severity.MEDIUM)
            )

            return Finding(
                code,
                severity,
                f"Display name claims {brand.name} but the sender is {addr.domain or 'unknown'}",
                (ref_header("From"),),
            )

    return None


def _one_edit_apart(a: str, b: str) -> bool:
    if a == b:
        return False

    if abs(len(a) - len(b)) > 1:
        return False

    if len(a) == len(b):
        differences = [i for i in range(len(a)) if a[i] != b[i]]

        if len(differences) == 1:
            return True

        if len(differences) == 2:
            i, j = differences
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]

        return False

    # Make a the longer string.
    if len(a) < len(b):
        a, b = b, a

    i = j = 0
    skipped = False

    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            i += 1

    return True


def _collect_hosts(parsed: ParsedEmail) -> dict[str, list[str]]:
    """host → refs, in order: From, Reply-To, then URLs. One entry per distinct host."""

    hosts: dict[str, list[str]] = {}

    def add(host: str, ref: str) -> None:
        if host:
            hosts.setdefault(host.lower(), []).append(ref)

    if parsed.headers.from_:
        add(parsed.headers.from_[0].domain, ref_header("From"))

    for addr in parsed.headers.reply_to:
        add(addr.domain, ref_header("Reply-To"))

    for i, url in enumerate(parsed.urls):
        add(url.host, ref_url(i))

    return hosts


def _split_host(host: str) -> tuple[str, list[str], list[str], bool] | None:
    """(label, sub_tokens, label_tokens, is_idn), or None if the host should be skipped."""

    info = domain_info(host)

    if info.is_ip or info.registrable is None or info.suffix is None:
        return None

    if info.registrable in _LEGIT:
        return None

    label = info.registrable[: -(len(info.suffix) + 1)]  # "paypa1.com" → "paypa1"

    if info.is_idn:
        with contextlib.suppress(idna.IDNAError):
            label = idna.decode(label)

    sub_tokens = [_skeleton(t) for t in _TOKEN_SPLIT.split(info.subdomain) if t]

    label_tokens = [_skeleton(t) for t in label.split("-") if t]

    return label, sub_tokens, label_tokens, info.is_idn


def _classify(
    label: str, sub_tokens: list[str], label_tokens: list[str], is_idn: bool
) -> tuple[str, Severity, Brand, str] | None:
    """(code, severity, brand, reason) for the first matching rule, or None."""

    label_skel = _skeleton(label)

    # Rule 1 — homograph
    if is_idn:
        for _, brand_skel, brand in _BRAND_LABELS:
            if label_skel == brand_skel:
                return ("lookalike.homograph", Severity.HIGH, brand, "foreign look-alike letters")

    # Rule 2 — typosquat
    for brand_label, brand_skel, brand in _BRAND_LABELS:
        if label_skel == brand_skel:
            return ("lookalike.typosquat", Severity.HIGH, brand, "look-alike characters")

        if len(brand_label) >= 6 and _one_edit_apart(label, brand_label):
            return ("lookalike.typosquat", Severity.HIGH, brand, "one character off")

    # Rule 3 — brand in subdomain
    for kw_skel, brand in _KEYWORDS:
        if kw_skel in sub_tokens:
            return ("lookalike.brand_in_subdomain", Severity.HIGH, brand, "brand name in subdomain")

    # Rule 4 — brand in domain name
    for kw_skel, brand in _KEYWORDS:
        if kw_skel in label_tokens:
            return ("lookalike.brand_in_domain", Severity.MEDIUM, brand, "brand name in domain")

    return None


def _userinfo(url: str) -> str:
    """Lowercased text before the last '@' in the URL's netloc; '' if there is none."""

    netloc = urlsplit(url).netloc

    if "@" not in netloc:
        return ""

    return netloc.rpartition("@")[0].lower()


def _brand_in_text(text: str) -> Brand | None:
    """The first brand whose real domain appears as a whole domain in `text`."""

    for pattern, brand in _BRAND_DOMAIN_PATTERNS:
        if pattern.search(text):
            return brand

    return None


def check_lookalike(parsed: ParsedEmail) -> list[Finding]:
    """Sender and link domains that imitate a known brand without being one."""

    findings: list[Finding] = []

    for host, refs in _collect_hosts(parsed).items():
        parts = _split_host(host)

        if parts is None:
            continue

        match = _classify(*parts)

        if match is None:
            continue

        code, severity, matched_brand, reason = match

        findings.append(
            Finding(
                code, severity, f"{host} looks like {matched_brand.name} ({reason})", tuple(refs)
            )
        )

    disguised: dict[str, tuple[Brand, list[str]]] = {}

    for i, u in enumerate(parsed.urls):
        info = _userinfo(u.url)

        if not info:
            continue

        userinfo_brand = _brand_in_text(info)

        if userinfo_brand is None:
            continue

        if domain_info(u.host).registrable in userinfo_brand.domains:
            continue

        disguised.setdefault(u.host, (userinfo_brand, []))[1].append(ref_url(i))

    for host, (brand, refs) in disguised.items():
        findings.append(
            Finding(
                "lookalike.brand_in_userinfo",
                Severity.HIGH,
                f"{host} is disguised as {brand.name} (a {brand.name} domain appears before the @)",
                tuple(refs),
            )
        )

    display = _display_name_finding(parsed)

    if display is not None:
        findings.append(display)

    return findings
