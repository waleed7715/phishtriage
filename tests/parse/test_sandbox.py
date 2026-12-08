"""Tests for phishtriage.parse.sandbox.run_sandboxed."""

import time
from pathlib import Path

import pytest

from phishtriage.parse.errors import ParseError, ParseTimeout, ResourceExceeded, TooManyParts
from phishtriage.parse.limits import ParseLimits
from phishtriage.parse.sandbox import run_sandboxed
from tests.parse import sandbox_targets as t

FAST = ParseLimits(
    sandbox_memory_bytes=512 * 1024 * 1024,
    sandbox_cpu_seconds=1,
    sandbox_wall_seconds=10,
)


def test_returns_the_result() -> None:
    assert run_sandboxed(t.length, b"hello", FAST) == 5


def test_large_result_does_not_deadlock() -> None:
    assert len(run_sandboxed(t.echo_big, b"x" * 1024, FAST)) == 1024 * 1000


def test_parse_error_keeps_its_class_and_message() -> None:
    with pytest.raises(TooManyParts) as exc_info:
        run_sandboxed(t.raise_parse_error, b"", FAST)
    assert str(exc_info.value) == "too_many_parts: 201 > 200"  # not doubled


def test_other_exceptions_become_parse_error() -> None:
    with pytest.raises(ParseError, match="ValueError"):
        run_sandboxed(t.raise_other, b"", FAST)


def test_memory_limit() -> None:
    with pytest.raises(ResourceExceeded, match="memory"):
        run_sandboxed(t.eat_memory, b"", FAST)


def test_result_too_big_to_send_reports_memory() -> None:
    limits = ParseLimits(sandbox_memory_bytes=64 * 1024 * 1024, sandbox_cpu_seconds=5)
    with pytest.raises(ResourceExceeded, match="memory"):  # not "Child exited with code 1"
        run_sandboxed(t.result_too_big_to_send, b"", limits)


def test_memory_budget_is_on_top_of_the_child_startup_footprint() -> None:
    # 8 MB fits a 32 MB budget even though the interpreter alone is larger than 32 MB.
    limits = ParseLimits(sandbox_memory_bytes=32 * 1024 * 1024, sandbox_cpu_seconds=5)
    assert run_sandboxed(t.allocate_8mb, b"", limits) == 8 * 1024 * 1024


def test_cpu_limit_kills_the_child() -> None:
    with pytest.raises(ResourceExceeded, match="exited"):
        run_sandboxed(t.spin, b"", FAST)


def test_wall_clock_timeout() -> None:
    limits = ParseLimits(sandbox_cpu_seconds=5, sandbox_wall_seconds=2)
    start = time.monotonic()
    with pytest.raises(ParseTimeout, match="parse_timeout"):
        run_sandboxed(t.sleep, b"", limits)
    assert time.monotonic() - start < 8  # killed, not waited out


def test_child_dying_silently() -> None:
    with pytest.raises(ResourceExceeded, match="code 3"):
        run_sandboxed(t.hard_exit, b"", FAST)


def test_child_cannot_write_files(tmp_path: Path) -> None:
    target = tmp_path / "leak.txt"
    with pytest.raises(ParseError, match="OSError"):
        run_sandboxed(t.write_file, str(target).encode(), FAST)
    assert not target.exists() or target.stat().st_size == 0


def test_no_child_processes_left_behind() -> None:
    import multiprocessing

    for target in (t.length, t.raise_other, t.spin):
        with pytest.raises((ParseError,)) if target is not t.length else _noop():
            run_sandboxed(target, b"", FAST)
    assert multiprocessing.active_children() == []


class _noop:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_: object) -> None:
        return None
