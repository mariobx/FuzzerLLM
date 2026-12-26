"""Static API precondition & lifecycle contract miner.

Pure-stdlib, fully offline, deterministic static analyzer that mines C, C++,
Python, and Rust source code for implicit API preconditions, buffer bounds,
and resource lifecycle (init/create -> use -> free/destroy) pairs so
generated fuzz harnesses avoid false crashes and exercise deep valid states.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.ingestion.stateful_graph import ApiGraph

__all__ = [
    "ContractKind",
    "ApiContract",
    "LifecyclePair",
    "ContractMiningReport",
    "mine_api_contracts_from_source",
    "mine_api_contracts_in_directory",
    "seed_api_graph_from_contracts",
]

ContractKind = Literal[
    "non_null",
    "min_size",
    "max_size",
    "alignment",
    "assertion_precondition",
    "lifecycle_init_free",
    "range_bound",
]

_MAX_LINE = 2048
_IGNORED_DIRS = {".git", ".venv", "node_modules", "target", "__pycache__"}
_SOURCE_EXTS = {".c", ".h", ".cc", ".cpp", ".hpp", ".py", ".rs"}

_ASSERT_RE = re.compile(
    r"^\s*(?:assert\s*\(|debug_assert!\s*\(|assert\s+)(.+)$"
)
_NULL_GUARD_RE = re.compile(
    r"^\s*if\s*\(\s*(!\s*\w+|\w+\s*==\s*NULL|\w+\s*==\s*nullptr)\s*\)"
    r"|\s*if\s+\w+\s+is\s+None\s*:"
)
_SIZE_RE = re.compile(
    r"^\s*if\s*\(\s*(\w+)\s*(<|<=|>|>=)\s*(\w+)\s*\)"
    r"|\s*if\s+\w+\s*(<|<=|>|>=)\s*\w+\s*:"
    r"|\s*\w+\.(len|size)\(\)\s*(<|<=|>|>=)\s*\w+"
)
_ALIGN_RE = re.compile(
    r"(%\s*(4|8|16)\s*(==|!=)\s*0|&\s*(3|7|15)\s*(==|!=)\s*0)"
)
_FUNC_DEF_RE = re.compile(
    r"^\s*(?:[\w\*]+\s+){1,5}\*?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{?"
    r"|\s*def\s+(\w+)\s*\("
    r"|\s*fn\s+(\w+)\s*\("
)
_C_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "return",
        "else",
        "sizeof",
        "do",
        "case",
        "break",
        "continue",
        "goto",
        "default",
    }
)
_INIT_SUFFIXES = ("_init", "_new", "_create", "_open")
_DESTROY_SUFFIXES = ("_free", "_destroy", "_close", "_cleanup")


@dataclass(frozen=True)
class ApiContract:
    """A single mined API precondition or lifecycle contract."""

    function_name: str
    file_path: str
    line_number: int
    kind: ContractKind
    expression: str
    guard_snippet: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "function_name": self.function_name,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "kind": self.kind,
            "expression": self.expression,
            "guard_snippet": self.guard_snippet,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class LifecyclePair:
    """A discovered init/destroy function pair sharing a common prefix."""

    prefix: str
    init_func: str
    destroy_func: str
    file_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "prefix": self.prefix,
            "init_func": self.init_func,
            "destroy_func": self.destroy_func,
            "file_path": self.file_path,
        }


@dataclass(frozen=True)
class ContractMiningReport:
    """Aggregated report of all mined contracts and lifecycle pairs."""

    language: str
    files_scanned: int
    contracts: list[ApiContract]
    lifecycle_pairs: list[LifecyclePair]
    harness_preamble_hints: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "files_scanned": self.files_scanned,
            "contracts": [c.to_dict() for c in self.contracts],
            "lifecycle_pairs": [p.to_dict() for p in self.lifecycle_pairs],
            "harness_preamble_hints": list(self.harness_preamble_hints),
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# API Contract Mining Report ({self.language})")
        lines.append("")
        lines.append(f"Files scanned: {self.files_scanned}")
        lines.append("")
        if self.contracts:
            lines.append("## Contracts")
            lines.append("")
            for c in self.contracts:
                lines.append(
                    f"- **{c.function_name}** [{c.kind}] "
                    f"({c.file_path}:{c.line_number}): {c.expression}"
                )
                lines.append(f"  - Guard: `{c.guard_snippet}`")
                lines.append(f"  - Rationale: {c.rationale}")
            lines.append("")
        if self.lifecycle_pairs:
            lines.append("## Lifecycle Pairs")
            lines.append("")
            for p in self.lifecycle_pairs:
                lines.append(
                    f"- `{p.init_func}` / `{p.destroy_func}` "
                    f"(prefix: `{p.prefix}`, {p.file_path})"
                )
            lines.append("")
        if self.harness_preamble_hints:
            lines.append("## Harness Preamble Hints")
            lines.append("")
            for h in self.harness_preamble_hints:
                lines.append(f"- {h}")
            lines.append("")
        return "\n".join(lines)


def _detect_language(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    if ext in (".c", ".h"):
        return "c"
    if ext in (".cc", ".cpp", ".hpp"):
        return "cpp"
    if ext == ".py":
        return "python"
    if ext == ".rs":
        return "rust"
    return "c"


def _extract_function_name(line: str) -> str:
    m = _FUNC_DEF_RE.match(line)
    if m:
        for g in m.groups():
            if g:
                if g in _C_KEYWORDS:
                    continue
                return g
    return "<unknown>"


def _mine_line(
    line: str,
    line_no: int,
    file_path: str,
    language: str,
    contracts: list[ApiContract],
) -> None:
    truncated = line[:_MAX_LINE]
    func = _extract_function_name(truncated)

    # 1. Assertion preconditions
    m = _ASSERT_RE.match(truncated)
    if m:
        expr = m.group(1).strip()
        contracts.append(
            ApiContract(
                function_name=func,
                file_path=file_path,
                line_number=line_no,
                kind="assertion_precondition",
                expression=expr,
                guard_snippet=truncated.strip(),
                rationale="Explicit assertion documents a required precondition.",
            )
        )
        return

    # 2. NULL / None guards
    m = _NULL_GUARD_RE.match(truncated)
    if m:
        contracts.append(
            ApiContract(
                function_name=func,
                file_path=file_path,
                line_number=line_no,
                kind="non_null",
                expression=truncated.strip(),
                guard_snippet=truncated.strip(),
                rationale="Pointer/None guard implies non-null precondition.",
            )
        )
        return

    # 3. Size / bounds checks
    m = _SIZE_RE.match(truncated)
    if m:
        groups = m.groups()
        op = next((g for g in groups if g in ("<", "<=", ">", ">=")), "<")
        kind: ContractKind = "min_size" if op in ("<", "<=") else "max_size"
        contracts.append(
            ApiContract(
                function_name=func,
                file_path=file_path,
                line_number=line_no,
                kind=kind,
                expression=truncated.strip(),
                guard_snippet=truncated.strip(),
                rationale="Size/bounds check implies a size precondition.",
            )
        )
        return

    # 4. Alignment checks
    m = _ALIGN_RE.search(truncated)
    if m:
        contracts.append(
            ApiContract(
                function_name=func,
                file_path=file_path,
                line_number=line_no,
                kind="alignment",
                expression=m.group(0).strip(),
                guard_snippet=truncated.strip(),
                rationale="Alignment check implies an alignment precondition.",
            )
        )
        return


def _mine_lifecycle_pairs(
    source_text: str,
    file_path: str,
    language: str,
    contracts: list[ApiContract],
) -> list[LifecyclePair]:
    pairs: list[LifecyclePair] = []
    seen: set[tuple[str, str, str]] = set()
    func_names: list[str] = []

    for line in source_text.splitlines():
        truncated = line[:_MAX_LINE]
        m = _FUNC_DEF_RE.match(truncated)
        if m:
            for g in m.groups():
                if g:
                    if g in _C_KEYWORDS:
                        break
                    func_names.append(g)
                    break

    for name in func_names:
        for suffix in _INIT_SUFFIXES:
            if name.endswith(suffix):
                prefix = name[: -len(suffix)]
                for d_suffix in _DESTROY_SUFFIXES:
                    destroy = prefix + d_suffix
                    if destroy in func_names:
                        key = (prefix, name, destroy)
                        if key not in seen:
                            seen.add(key)
                            pairs.append(
                                LifecyclePair(
                                    prefix=prefix,
                                    init_func=name,
                                    destroy_func=destroy,
                                    file_path=file_path,
                                )
                            )
                            contracts.append(
                                ApiContract(
                                    function_name=name,
                                    file_path=file_path,
                                    line_number=0,
                                    kind="lifecycle_init_free",
                                    expression=f"{name} / {destroy}",
                                    guard_snippet=f"Call {name}() before use; {destroy}() before return.",
                                    rationale="Lifecycle pair: init must be paired with destroy to avoid leaks/UAF.",
                                )
                            )
                break

    return pairs


def _synthesize_hints(
    language: str,
    contracts: list[ApiContract],
    lifecycle_pairs: list[LifecyclePair],
) -> list[str]:
    hints: list[str] = []
    for pair in lifecycle_pairs:
        hints.append(
            f"Call {pair.init_func}() before fuzz target and "
            f"{pair.destroy_func}() before returning to avoid leaks/UAF false crashes."
        )
    for c in contracts:
        if c.kind == "non_null":
            hints.append(
                f"Ensure non-null argument for {c.function_name} "
                f"({c.expression}) to avoid null-deref false crashes."
            )
        elif c.kind in ("min_size", "max_size"):
            hints.append(
                f"Respect size bound for {c.function_name} "
                f"({c.expression}) to avoid OOB false crashes."
            )
        elif c.kind == "alignment":
            hints.append(
                f"Align buffer to required boundary for {c.function_name} "
                f"({c.expression}) to avoid alignment false crashes."
            )
        elif c.kind == "assertion_precondition":
            hints.append(
                f"Satisfy assertion precondition for {c.function_name} "
                f"({c.expression}) to avoid assert-abort false crashes."
            )
    return hints


def mine_api_contracts_from_source(
    source_text: str,
    *,
    language: str = "c",
    file_path: str = "<memory>",
) -> ContractMiningReport:
    """Mine API contracts from a single source text."""
    contracts: list[ApiContract] = []
    lines = source_text.splitlines()

    for i, line in enumerate(lines, start=1):
        _mine_line(line, i, file_path, language, contracts)

    lifecycle_pairs = _mine_lifecycle_pairs(source_text, file_path, language, contracts)
    hints = _synthesize_hints(language, contracts, lifecycle_pairs)

    return ContractMiningReport(
        language=language,
        files_scanned=1,
        contracts=contracts,
        lifecycle_pairs=lifecycle_pairs,
        harness_preamble_hints=hints,
    )


def mine_api_contracts_in_directory(
    root_dir: Path,
    *,
    max_files: int = 200,
) -> ContractMiningReport:
    """Scan a directory tree for source files and mine API contracts."""
    contracts: list[ApiContract] = []
    lifecycle_pairs: list[LifecyclePair] = []
    files_scanned = 0
    languages: set[str] = set()

    for path in sorted(root_dir.rglob("*")):
        if files_scanned >= max_files:
            break
        if not path.is_file() or path.suffix.lower() not in _SOURCE_EXTS:
            continue
        if any(part in _IGNORED_DIRS for part in path.parts):
            continue

        try:
            source_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        language = _detect_language(str(path))
        report = mine_api_contracts_from_source(
            source_text,
            language=language,
            file_path=str(path),
        )
        contracts.extend(report.contracts)
        lifecycle_pairs.extend(report.lifecycle_pairs)
        languages.add(language)
        files_scanned += 1

    report_language = (
        next(iter(languages)) if len(languages) == 1 else "mixed"
    )
    hints = _synthesize_hints(report_language, contracts, lifecycle_pairs)

    return ContractMiningReport(
        language=report_language,
        files_scanned=files_scanned,
        contracts=contracts,
        lifecycle_pairs=lifecycle_pairs,
        harness_preamble_hints=hints,
    )


def seed_api_graph_from_contracts(
    report: ContractMiningReport,
    graph: ApiGraph | None = None,
) -> ApiGraph:
    """Seed a stateful API graph with edges implied by lifecycle contracts."""
    graph = graph or ApiGraph()

    for pair in report.lifecycle_pairs:
        graph.add_edge(pair.init_func, pair.destroy_func, weight=1.5)
        for contract in report.contracts:
            if (
                contract.function_name.startswith(pair.prefix)
                and contract.function_name
                not in (pair.init_func, pair.destroy_func, "<unknown>")
            ):
                graph.add_edge(
                    pair.init_func,
                    contract.function_name,
                    weight=1.5,
                )
                graph.add_edge(
                    contract.function_name,
                    pair.destroy_func,
                    weight=1.5,
                )

    return graph