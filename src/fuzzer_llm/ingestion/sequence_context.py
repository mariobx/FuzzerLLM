from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.stateful_graph import (
    ApiSequence,
    build_stateful_sequences,
    render_sequence_hint,
)


def build_sequence_index(symbols: list[Any]) -> dict[str, ApiSequence]:
    """Return {container_name: ApiSequence} for all containers with >= 2 methods."""
    sequences = build_stateful_sequences(symbols)
    index: dict[str, ApiSequence] = {}
    for seq in sequences:
        if len(seq.init_methods) + len(seq.mutator_methods) + len(seq.query_methods) + len(seq.cleanup_methods) >= 2:
            index[seq.container] = seq
    return index


def sequence_hint_for_symbol(
    symbol: Any,
    index: dict[str, ApiSequence],
) -> str:
    """Return a concise stateful lifecycle hint string for `symbol`, or ''."""
    qualname = getattr(symbol, "qualname", "")
    if not qualname or "." not in qualname:
        return ""
    container = qualname.split(".", 1)[0]
    seq = index.get(container)
    if seq is None:
        return ""
    hint = render_sequence_hint(seq)
    return hint[:500]


# ---------------------------------------------------------------------------
# M488 – WildSync call-sequence mining from repo tests/examples/benches
# ---------------------------------------------------------------------------

_IGNORED_DIRS = frozenset({".git", ".venv", "node_modules", "target", "__pycache__"})

_PY_NOISE = frozenset({
    "assert*", "print", "len", "str", "int", "bytes", "list", "dict", "set",
    "range", "enumerate", "isinstance", "pytest", "raises", "parametrize",
    "fixture", "mark",
})

_LANG_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "assert",
    "printf", "println", "expect", "unwrap", "len", "make", "new",
})

_NATIVE_EXTS = frozenset({".c", ".cc", ".cpp", ".rs", ".go", ".js", ".ts", ".kt", ".swift"})


def _collapse_consecutive(seq: list[str]) -> list[str]:
    """Remove consecutive duplicate entries while preserving order."""
    if not seq:
        return []
    result = [seq[0]]
    for item in seq[1:]:
        if item != result[-1]:
            result.append(item)
    return result


def _py_call_names(tree: ast.Module) -> list[str]:
    """Walk *tree* in source order and return called function/method names,
    filtering out test/builtin noise."""
    calls: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name: str | None = None
        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
        if name is not None and name not in _PY_NOISE:
            calls.append(name)
    return calls


def _py_function_sequences(tree: ast.Module) -> list[list[str]]:
    """Return ordered call sequences per top-level function/method in *tree*."""
    sequences: list[list[str]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            seq = _py_call_names(node)
            if seq:
                sequences.append(seq)
    # Module-level statements (outside any function) as a fallback sequence.
    if not sequences:
        top_level: list[str] = []
        for node in tree.body:
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    func = child.func
                    name: str | None = None
                    if isinstance(func, ast.Name):
                        name = func.id
                    elif isinstance(func, ast.Attribute):
                        name = func.attr
                    if name is not None and name not in _PY_NOISE:
                        top_level.append(name)
        if top_level:
            sequences.append(top_level)
    return sequences


def _native_function_bodies(source: str) -> list[str]:
    """Extract body substrings for each function block via brace-matching.

    Handles C/C++/Rust/Go/Kotlin/Swift/JS/TS function definitions by finding
    every ``)`` followed by optional qualifiers (``const``, ``throws``,
    ``async``, ``-> Type``, etc.) and a ``{``, then scanning balanced braces
    to extract the body text.  If no function-header ``{}`` matched but the
    source contains >= 2 call tokens, falls back to returning the whole source.
    """
    bodies: list[str] = []

    # After each ')' find optional qualifiers and then '{'.
    for m in re.finditer(r"\)", source):
        pos = m.end()
        brace_pos = -1
        length = len(source)
        while pos < length:
            ch = source[pos]
            if ch == "{":
                brace_pos = pos
                break
            if ch == ";":
                # Forward declaration or prototype — no body.
                break
            pos += 1

        if brace_pos < 0:
            continue

        # Scan balanced braces from the opening '{'.
        depth = 0
        end = brace_pos
        for i in range(brace_pos, length):
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break

        bodies.append(source[brace_pos + 1:end])

    # Fallback: no function-header '{}' matched but there are enough calls.
    if not bodies and len(_native_call_tokens(source)) >= 2:
        bodies.append(source)

    return bodies


def _native_call_tokens(body: str) -> list[str]:
    """Extract ordered identifier call tokens from a function body string."""
    raw = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", body)
    return [tok for tok in raw if tok not in _LANG_KEYWORDS]


def mine_call_sequences_from_tests(
    repo_root: Path,
    *,
    max_sequences: int = 16,
) -> list[list[str]]:
    """Mine call sequences from *tests*, *examples*, and *benches* subdirectories.

    Returns a deduplicated, capped list of multi-call sequences (length >= 2)
    with consecutive duplicates collapsed.
    """
    root = Path(repo_root)
    scan_dirs = ["tests", "examples", "benches"]

    # Collect eligible files in deterministic sorted order.
    source_files: list[Path] = []
    for dirname in scan_dirs:
        dirpath = root / dirname
        if not dirpath.is_dir():
            continue
        for path in sorted(dirpath.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            if path.suffix == ".py" or path.suffix in _NATIVE_EXTS:
                source_files.append(path)

    # Gather raw sequences from every file.
    raw_sequences: list[list[str]] = []

    for fpath in source_files:
        try:
            source = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if fpath.suffix == ".py":
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            raw_sequences.extend(_py_function_sequences(tree))
        else:
            for body in _native_function_bodies(source):
                tokens = _native_call_tokens(body)
                if tokens:
                    raw_sequences.append(tokens)

    # Post-process: collapse consecutive duplicates, keep len >= 2, deduplicate.
    seen: set[tuple[str, ...]] = set()
    result: list[list[str]] = []

    for seq in raw_sequences:
        collapsed = _collapse_consecutive(seq)
        if len(collapsed) < 2:
            continue
        key = tuple(collapsed)
        if key not in seen:
            seen.add(key)
            result.append(collapsed)
            if len(result) >= max_sequences:
                break

    return result