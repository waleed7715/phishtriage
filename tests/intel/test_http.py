"""Tests for the shared HTTP layer: rate limiting, retries, size caps and secret handling."""

import json

import httpx
import pytest
import respx

from phishtriage.intel.errors import IntelUnavailable
from phishtriage.intel.http import Chain, HttpReply, IntelHttpClient, RateLimiter

BASE = "https://intel.example.test"
KEY = "test-api-key"


class FakeTime:
    """A clock that only moves when something sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _client(t: FakeTime, **kwargs: object) -> IntelHttpClient:
    return IntelHttpClient("testsrc", BASE, sleep=t.sleep, **kwargs)  # type: ignore[arg-type]


# ---------- RateLimiter ----------


async def test_limiter_allows_a_burst_then_waits() -> None:
    t = FakeTime()
    limiter = RateLimiter(4, 60.0, clock=t.clock, sleep=t.sleep)
    for _ in range(4):
        await limiter.acquire()
    assert t.sleeps == []
    await limiter.acquire()
    assert t.sleeps == [pytest.approx(15.0)]  # 4 per minute: one token every 15 s


async def test_limiter_refills_over_time() -> None:
    t = FakeTime()
    limiter = RateLimiter(4, 60.0, clock=t.clock, sleep=t.sleep)
    for _ in range(4):
        await limiter.acquire()
    t.now += 30.0  # two tokens' worth
    await limiter.acquire()
    await limiter.acquire()
    assert t.sleeps == []


# ---------- success, errors and retries ----------


@respx.mock
async def test_success_returns_reply() -> None:
    respx.get(f"{BASE}/thing").mock(return_value=httpx.Response(200, json={"ok": True}))
    async with _client(FakeTime()) as c:
        reply = await c.request("GET", "/thing")
    assert isinstance(reply, HttpReply)
    assert reply.status == 200
    assert reply.json() == {"ok": True}


@respx.mock
async def test_404_is_returned_not_retried() -> None:
    route = respx.get(f"{BASE}/missing").mock(return_value=httpx.Response(404))
    async with _client(FakeTime()) as c:
        reply = await c.request("GET", "/missing")
    assert reply.status == 404
    assert route.call_count == 1


@respx.mock
async def test_5xx_is_retried_with_backoff() -> None:
    route = respx.get(f"{BASE}/flaky").mock(
        side_effect=[httpx.Response(503), httpx.Response(503), httpx.Response(200, json={})]
    )
    t = FakeTime()
    async with _client(t) as c:
        reply = await c.request("GET", "/flaky")
    assert reply.status == 200
    assert route.call_count == 3
    assert t.sleeps == [0.5, 1.0]


@respx.mock
async def test_retry_after_is_honored_and_capped() -> None:
    respx.get(f"{BASE}/slow").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.Response(429, headers={"Retry-After": "10000"}),
            httpx.Response(200, json={}),
        ]
    )
    t = FakeTime()
    async with _client(t) as c:
        await c.request("GET", "/slow")
    assert t.sleeps == [7.0, 30.0]


@respx.mock
async def test_gives_up_after_max_retries() -> None:
    route = respx.get(f"{BASE}/down").mock(return_value=httpx.Response(500))
    t = FakeTime()
    async with _client(t, max_retries=2) as c:
        with pytest.raises(IntelUnavailable, match="testsrc: HTTP 500 after 3 attempts"):
            await c.request("GET", "/down")
    assert route.call_count == 3
    assert len(t.sleeps) == 2  # no sleep after the last attempt


@respx.mock
async def test_transport_errors_are_retried() -> None:
    respx.get(f"{BASE}/t").mock(
        side_effect=[httpx.ConnectTimeout("boom"), httpx.Response(200, json={})]
    )
    async with _client(FakeTime()) as c:
        assert (await c.request("GET", "/t")).status == 200


@respx.mock
async def test_limiter_runs_before_every_attempt() -> None:
    respx.get(f"{BASE}/x").mock(side_effect=[httpx.Response(503), httpx.Response(200, json={})])
    t = FakeTime()
    limiter = RateLimiter(1, 10.0, clock=t.clock, sleep=t.sleep)
    async with _client(t, limiter=limiter) as c:
        await c.request("GET", "/x")
    # attempt 1: token available; backoff 0.5 s; attempt 2: waits for the next token (9.5 s more)
    assert t.sleeps == [0.5, pytest.approx(9.5)]


@respx.mock
async def test_oversized_response_is_rejected_without_retry() -> None:
    route = respx.get(f"{BASE}/big").mock(return_value=httpx.Response(200, content=b"x" * 5000))
    async with _client(FakeTime(), max_response_bytes=1000) as c:
        with pytest.raises(IntelUnavailable, match="too large"):
            await c.request("GET", "/big")
    assert route.call_count == 1


# ---------- headers and secrets ----------


@respx.mock
async def test_headers_and_secrets_are_sent() -> None:
    route = respx.get(f"{BASE}/h").mock(return_value=httpx.Response(200, json={}))
    async with _client(
        FakeTime(), headers={"Accept": "application/json"}, secret_headers={"x-apikey": KEY}
    ) as c:
        await c.request("GET", "/h")
    sent = route.calls.last.request.headers
    assert sent["x-apikey"] == KEY
    assert sent["accept"] == "application/json"
    assert sent["user-agent"].startswith("phishtriage")


@respx.mock
async def test_secrets_never_appear_in_errors() -> None:
    respx.get(f"{BASE}/down").mock(return_value=httpx.Response(503))
    async with _client(FakeTime(), secret_headers={"x-apikey": KEY}, max_retries=0) as c:
        with pytest.raises(IntelUnavailable) as exc_info:
            await c.request("GET", "/down", params={"q": "evil.xyz"})
    for text in (str(exc_info.value), repr(exc_info.value), exc_info.value.reason):
        assert KEY not in text
        assert "evil.xyz" not in text  # nor the query


def test_secrets_with_redirects_are_refused() -> None:
    with pytest.raises(ValueError, match="redirect"):
        IntelHttpClient("x", BASE, secret_headers={"x-apikey": KEY}, follow_redirects=True)


@respx.mock
async def test_json_body_is_sent() -> None:
    route = respx.post(f"{BASE}/api").mock(return_value=httpx.Response(200, json={}))
    async with _client(FakeTime()) as c:
        await c.request("POST", "/api", json={"query": "search_ioc", "search_term": "evil.xyz"})
    sent = route.calls.last.request
    assert json.loads(sent.content) == {"query": "search_ioc", "search_term": "evil.xyz"}
    assert sent.headers["content-type"] == "application/json"


async def test_chain_acquires_in_order_and_stops_on_error() -> None:
    order: list[str] = []

    class Part:
        def __init__(self, name: str, fail: bool = False) -> None:
            self.name, self.fail = name, fail

        async def acquire(self) -> None:
            order.append(self.name)
            if self.fail:
                raise RuntimeError(self.name)

    await Chain(Part("rate"), Part("quota")).acquire()
    assert order == ["rate", "quota"]
    order.clear()
    with pytest.raises(RuntimeError, match="quota"):
        await Chain(Part("rate"), Part("quota", fail=True), Part("never")).acquire()
    assert order == ["rate", "quota"]
