import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Self

from phishtriage.parse.urls import normalize_url


class IndicatorKind(StrEnum):
    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    SHA256 = "sha256"


class LookupStatus(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"


@dataclass(frozen=True, slots=True)
class Indicator:
    kind: IndicatorKind
    value: str

    def __post_init__(self) -> None:
        normalized = self._normalize(self.kind, self.value)

        if normalized != self.value:
            raise ValueError(f"invalid {self.kind.value}: {self.value[:100]!r} is not normalized")

    @staticmethod
    def _normalize(kind: IndicatorKind, value: str) -> str:
        if kind == IndicatorKind.DOMAIN:
            normalized = value.strip().lower().removesuffix(".")
            if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", normalized):
                raise ValueError(f"invalid {kind.value}: {value[:100]!r}")
            return normalized

        if kind == IndicatorKind.URL:
            normalized_url = normalize_url(value)
            if normalized_url is None:
                raise ValueError(f"invalid {kind.value}: {value[:100]!r}")
            return normalized_url

        if kind == IndicatorKind.IP:
            try:
                return str(ipaddress.ip_address(value.strip()))
            except ValueError as e:
                raise ValueError(f"invalid {kind.value}: {value[:100]!r}") from e

        if kind == IndicatorKind.SHA256:
            normalized = value.strip().lower()
            if not re.fullmatch(r"[a-f0-9]{64}", normalized):
                raise ValueError(f"invalid {kind.value}: {value[:100]!r}")
            return normalized

        raise ValueError(f"Unsupported indicator kind: {kind}")

    @classmethod
    def domain(cls, d: str) -> Self:
        return cls(IndicatorKind.DOMAIN, cls._normalize(IndicatorKind.DOMAIN, d))

    @classmethod
    def url(cls, u: str) -> Self:
        return cls(IndicatorKind.URL, cls._normalize(IndicatorKind.URL, u))

    @classmethod
    def ip(cls, ip: str) -> Self:
        return cls(IndicatorKind.IP, cls._normalize(IndicatorKind.IP, ip))

    @classmethod
    def sha256(cls, s: str) -> Self:
        return cls(IndicatorKind.SHA256, cls._normalize(IndicatorKind.SHA256, s))


@dataclass(frozen=True, slots=True)
class IntelResult:
    source: str
    indicator: Indicator
    status: LookupStatus
    data: dict[str, Any]
    fetched_at: datetime
    cached: bool = False
