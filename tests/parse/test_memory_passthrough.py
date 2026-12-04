"""Every broad `except Exception` in the parser must let MemoryError through.

A swallowed MemoryError becomes a wrong answer (a "corrupt" zip, "no QR codes",
"no URLs") instead of the sandbox's resource_exceeded.
"""

import ast
from pathlib import Path

import pytest

PARSE_DIR = Path(__file__).resolve().parents[2] / "src" / "phishtriage" / "parse"
EXEMPT = {"sandbox.py"}  # the child's last-resort handler deals with MemoryError itself


def _names(node: ast.expr | None) -> set[str]:
    if node is None:
        return {"<bare>"}
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Tuple):
        return {n.id for n in node.elts if isinstance(n, ast.Name)}
    return set()


def _violations(path: Path) -> list[int]:
    bad: list[int] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if not isinstance(node, ast.Try):
            continue
        seen_memory = False
        for handler in node.handlers:
            names = _names(handler.type)
            if "MemoryError" in names:
                seen_memory = True
            if names & {"Exception", "BaseException", "<bare>"} and not seen_memory:
                bad.append(handler.lineno)
    return bad


@pytest.mark.parametrize(
    "path",
    sorted(p for p in PARSE_DIR.glob("*.py") if p.name not in EXEMPT),
    ids=lambda p: p.name,
)
def test_broad_handlers_let_memory_error_through(path: Path) -> None:
    assert _violations(path) == [], f"{path.name}: add `except MemoryError: raise` above line(s)"


def test_detector_flags_a_bare_broad_handler(tmp_path: Path) -> None:
    src = tmp_path / "bad.py"
    src.write_text("try:\n    pass\nexcept Exception:\n    pass\n")
    assert _violations(src) == [3]


def test_detector_accepts_a_passthrough(tmp_path: Path) -> None:
    src = tmp_path / "good.py"
    src.write_text("try:\n    pass\nexcept MemoryError:\n    raise\nexcept Exception:\n    pass\n")
    assert _violations(src) == []
