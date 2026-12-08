"""Module-level targets for sandbox tests (spawned children import these by name)."""

import os
import time

from phishtriage.parse.errors import TooManyParts
from phishtriage.parse.limits import ParseLimits


def length(raw: bytes, limits: ParseLimits) -> int:
    return len(raw)


def echo_big(raw: bytes, limits: ParseLimits) -> bytes:
    return raw * 1000  # larger than a pipe buffer: catches join-before-recv deadlocks


def raise_parse_error(raw: bytes, limits: ParseLimits) -> int:
    raise TooManyParts("201 > 200")


def raise_other(raw: bytes, limits: ParseLimits) -> int:
    raise ValueError("library bug")


def eat_memory(raw: bytes, limits: ParseLimits) -> int:
    return len(bytearray(4 * 1024 * 1024 * 1024))


def spin(raw: bytes, limits: ParseLimits) -> int:
    while True:
        pass


def sleep(raw: bytes, limits: ParseLimits) -> int:
    time.sleep(60)
    return 0


def hard_exit(raw: bytes, limits: ParseLimits) -> int:
    os._exit(3)


def write_file(raw: bytes, limits: ParseLimits) -> int:
    with open(raw.decode(), "w") as f:
        f.write("leaked email content")
    return 0


def result_too_big_to_send(raw: bytes, limits: ParseLimits) -> list[bytes]:
    # Fits in the budget, but pickling it for the pipe needs the same again.
    return [bytes(1024 * 1024) for _ in range(limits.sandbox_memory_bytes * 6 // 10 // 2**20)]


def allocate_8mb(raw: bytes, limits: ParseLimits) -> int:
    return len(bytearray(8 * 1024 * 1024))
