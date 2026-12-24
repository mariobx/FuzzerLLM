"""Hard-reject filters for ingestion.

Filters symbols early in the ingestion pipeline so that only meaningful,
non-test, non-generated targets reach the fuzzer/LLM stages. Checks are
evaluated in strict priority order; the first matching reason wins.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel


class RejectedTarget(BaseModel):
    target_id: str
    language: str
    file_path: str
    name: str
    reason: str


_DUNDER_TRIVIAL = {
    "__str__",
    "__repr__",
    "__eq__",
    "__hash__",
    "__len__",
}

_ENTRYPOINTS = {"main", "__main__", "init"}

_TEST_NAME_PREFIXES = ("test_", "Test", "Benchmark", "Fuzz", "fuzz_")

_TEST_SOURCE_MARKERS = ("@pytest.fixture", "#[test]", "#[cfg(test)]")

_SERVER_MARKERS = (
    "serve_forever",
    "listenAndServe",
    "app.listen(",
    "http.createServer",
    "uvicorn.run",
    "TcpListener::bind",
)

# Faithful literal form of the spec's parser-name regex.
_PARSER_TOKENS = re.compile(
    r"parse|decode|deserialize|unmarshal|read|inflate|verify|lex|tokenize"
)

# Trivial one-line getter/setter bodies (self/this accessors).
_GETTER_SETTER_RE = re.compile(r"return\s+(self|this)\.(?:\w+)?|(?:self|this)\.\w+\s*=")


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


def check_hard_reject(symbol: Any, caller_count: int = 0) -> str | None:
    """Return the exact reject reason, or None when the symbol survives."""
    name = _as_str(getattr(symbol, "name", ""))
    source = _as_str(getattr(symbol, "source_code", ""))
    file_path = _as_str(getattr(symbol, "file_path", ""))

    # 1. Test files.
    if getattr(symbol, "is_test_file", False) is True:
        return "test_file"

    # 2. Test functions.
    if name.startswith(_TEST_NAME_PREFIXES):
        return "test_function"
    if name == "LLVMFuzzerTestOneInput":
        return "test_function"
    if any(marker in source for marker in _TEST_SOURCE_MARKERS):
        return "test_function"

    # 3. Entrypoints.
    if name in _ENTRYPOINTS:
        return "entrypoint_main"
    if '__name__ == "__main__"' in source:
        return "entrypoint_main"

    # 4. Dunder trivial / trivial 1-line getter/setter.
    loc = getattr(symbol, "loc", 0)
    if name in _DUNDER_TRIVIAL:
        return "dunder_trivial"
    if loc <= 3 and _GETTER_SETTER_RE.search(source):
        return "dunder_trivial"

    # 5. Too small.
    complexity = getattr(symbol, "complexity_proxy", 0)
    if loc < 3 and complexity < 2:
        return "too_small"

    # 6. Server loops.
    if any(marker in source for marker in _SERVER_MARKERS):
        return "server_loop"

    # 7. Private, uncalled, non-parser symbols.
    if (
        not getattr(symbol, "is_exported", False)
        and caller_count == 0
        and not _PARSER_TOKENS.search(name)
    ):
        return "private_uncalled"

    # 8. Generated or migration code.
    if (
        "migrations/" in file_path
        or "generated/" in file_path
        or ".gen." in file_path
    ):
        return "generated_or_migration"

    return None


def filter_symbols(
    symbols: list[Any], call_edges: list[tuple[str, str]]
) -> tuple[list[Any], list[RejectedTarget]]:
    """Split ``symbols`` into survivors and :class:`RejectedTarget` rejects."""
    survivors: list[Any] = []
    rejected: list[RejectedTarget] = []

    for symbol in symbols:
        tid = _as_str(getattr(symbol, "target_id", ""))
        name = _as_str(getattr(symbol, "name", ""))
        caller_count = sum(
            1 for _, callee in call_edges if _as_str(callee) in (tid, name)
        )

        reason = check_hard_reject(symbol, caller_count)
        if reason is None:
            survivors.append(symbol)
        else:
            rejected.append(
                RejectedTarget(
                    target_id=_as_str(getattr(symbol, "target_id", "")),
                    language=_as_str(getattr(symbol, "language", "")),
                    file_path=_as_str(getattr(symbol, "file_path", "")),
                    name=name,
                    reason=reason,
                )
            )

    return survivors, rejected
