import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, Self

import httpx

from phishtriage.intel.errors import IntelUnavailable

_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})


def _parse_retry_after(value: str | None) -> float | None:
    """Seconds from a Retry-After header, if it's a non-negative whole number; else None."""

    if value is None:
        return None

    value = value.strip()

    return float(value) if value.isdigit() and float(value) >= 0 else None


class Acquirer(Protocol):
    async def acquire(self) -> None: ...


class Chain:
    """Acquire from several limiters, in order (e.g. per-minute rate, then daily quota)."""

    def __init__(self, *parts: Acquirer) -> None:
        self._parts = parts

    async def acquire(self) -> None:
        for part in self._parts:
            await part.acquire()


class RateLimiter:
    def __init__(
        self,
        rate: int,
        per: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._rate = rate
        self._per = per
        self._clock = clock
        self._sleep = sleep

        self._tokens = float(rate)
        self._last = float(clock())
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            elapsed = self._clock() - self._last

            self._tokens = min(self._rate, self._tokens + elapsed * (self._rate / self._per))

            self._last = self._clock()

            if self._tokens < 1:
                wait_time = (1 - self._tokens) * (self._per / self._rate)
                await self._sleep(wait_time)

                elapsed = self._clock() - self._last

                self._tokens = min(self._rate, self._tokens + elapsed * (self._rate / self._per))
                self._last = self._clock()

            self._tokens -= 1


@dataclass(frozen=True, slots=True)
class HttpReply:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str = ""

    def json(self) -> Any:
        return json.loads(self.body)


class IntelHttpClient:
    def __init__(
        self,
        source: str,
        base_url: str,
        *,
        headers: Mapping[str, str] | None = None,
        secret_headers: Mapping[str, str] | None = None,
        limiter: Acquirer | None = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        max_backoff: float = 30.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        follow_redirects: bool = False,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if secret_headers and follow_redirects:
            raise ValueError("Message contains redirects and secret headers, which is not allowed.")

        merged_headers = {
            "User-Agent": "phishtriage (+https://github.com/waleed7715/phishtriage)",
            **(headers or {}),
            **(secret_headers or {}),
        }

        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout),
            follow_redirects=follow_redirects,
            headers=merged_headers,
        )

        self._source = source
        self._base_url = base_url
        self._limiter = limiter
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff_base = backoff_base
        self._max_backoff = max_backoff
        self._max_response_bytes = max_response_bytes
        self._sleep = sleep

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json: Any = None,
    ) -> HttpReply:
        """Send one request with rate limiting, retries, backoff and a response size cap."""

        attempts = self._max_retries + 1
        problem = ""

        for attempt in range(attempts):
            # 1. Rate limit: every attempt, including retries, counts against the service's limit
            if self._limiter is not None:
                await self._limiter.acquire()

            retry_after: float | None = None

            try:
                # 2. Send, and read the body with a running size check
                async with self._client.stream(
                    method, path, params=params, data=data, json=json
                ) as resp:
                    body = bytearray()
                    async for chunk in resp.aiter_bytes():
                        body.extend(chunk)

                        if len(body) > self._max_response_bytes:
                            raise IntelUnavailable(self._source, "response too large")

                    status = resp.status_code
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    url = str(resp.url)

            except httpx.TransportError as e:
                # 3. Timeout or connection failure: remember it, then retry
                problem = type(e).__name__

            else:
                # 4. Retryable status: remember it (and any Retry-After), then retry
                if status in _RETRYABLE_STATUSES:
                    problem = f"HTTP {status}"

                    if status == 429:
                        retry_after = _parse_retry_after(headers.get("retry-after"))

                else:
                    # 5. Anything else, including 404, is the answer
                    return HttpReply(status, headers, bytes(body), url)

            # 6. Wait before the next attempt, but never after the last one
            if attempt < attempts - 1:
                delay = retry_after if retry_after is not None else self._backoff_base * 2**attempt
                await self._sleep(min(self._max_backoff, delay))

        raise IntelUnavailable(self._source, f"{problem} after {attempts} attempts")

    async def aclose(self) -> None:
        """Close the underlying connection pool"""

        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
