"""Which indicators in an email are worth looking up, and where each one appears."""

from collections.abc import Callable
from dataclasses import dataclass

from phishtriage.checks.findings import ref_attachment, ref_header, ref_url
from phishtriage.intel.models import Indicator, IndicatorKind
from phishtriage.parse import ParsedEmail
from phishtriage.parse.domains import domain_info


def _registrable(domain: str) -> str | None:
    """Registrable domain of an address's domain; None if empty or it has none."""

    return domain_info(domain).registrable if domain else None


@dataclass(frozen=True, slots=True)
class IndicatorRefs:
    """An indicator, every place in the email it appears, and in what role."""

    indicator: Indicator
    refs: tuple[str, ...]
    roles: frozenset[str]


def collect_indicators(parsed: ParsedEmail, max_per_kind: int = 20) -> tuple[IndicatorRefs, ...]:
    """Domains, IPs, URLs and attachment hashes from the email, merged, in first-seen order."""

    refs: dict[Indicator, list[str]] = {}
    roles: dict[Indicator, set[str]] = {}
    per_kind: dict[IndicatorKind, int] = {}

    def add(make: Callable[[str], Indicator], value: str, ref: str, role: str) -> None:
        try:
            indicator = make(value)
        except ValueError:
            return  # not a valid indicator

        if indicator not in refs:
            if per_kind.get(indicator.kind, 0) >= max_per_kind:
                return

            per_kind[indicator.kind] = per_kind.get(indicator.kind, 0) + 1
            refs[indicator] = []
            roles[indicator] = set()

        if ref not in refs[indicator]:
            refs[indicator].append(ref)

        roles[indicator].add(role)

    h = parsed.headers

    # 1. Sender
    if h.from_:
        reg = _registrable(h.from_[0].domain)

        if reg is not None:
            add(Indicator.domain, reg, ref_header("From"), "sender")

    # 2. Reply-To
    for addr in h.reply_to:
        reg = _registrable(addr.domain)

        if reg is not None:
            add(Indicator.domain, reg, ref_header("Reply-To"), "reply_to")

    # 3. Links: the host (as an IP or a registrable domain), and the full URL
    for i, u in enumerate(parsed.urls):
        ref = ref_url(i)
        info = domain_info(u.host) if u.host else None

        if info is not None and info.is_ip:
            add(Indicator.ip, u.host, ref, "link")

        elif info is not None and info.registrable:
            add(Indicator.domain, info.registrable, ref, "link")

        add(Indicator.url, u.url, ref, "link")

    # 4. Attachments
    for i, att in enumerate(parsed.attachments):
        add(Indicator.sha256, att.sha256, ref_attachment(i), "attachment")

    return tuple(IndicatorRefs(ind, tuple(refs[ind]), frozenset(roles[ind])) for ind in refs)
