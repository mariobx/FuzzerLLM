"""Static call graph analysis and centrality-based ROI ranking.

Inspired by HLPFuzz (USENIX Security '25) and Fuzz Introspector, this module
performs static analysis of multi-language source trees to build call graphs,
compute PageRank centrality, and rank functions by fuzzing return-on-investment.
"""

from __future__ import annotations

import ast
import os
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Language = Literal["python", "c", "cpp", "rust", "go"]

SUPPORTED_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".rs",
    ".go",
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "target",
        "build",
        "dist",
        "tests",
        "__pycache__",
    }
)

PYTHON_DANGEROUS_SINKS: tuple[str, ...] = (
    "eval",
    "exec",
    "pickle.loads",
    "yaml.load",
    "subprocess",
    "marshal.loads",
    "ctypes",
    "sqlite3",
    "xml.etree",
)

C_DANGEROUS_SINKS: tuple[str, ...] = (
    "memcpy",
    "memmove",
    "strcpy",
    "sprintf",
    "realloc",
    "malloc",
    "free",
    "sscanf",
    "transmute",
    "from_raw_parts",
    "unsafe",
    "exec.Command",
)

PAGERANK_DAMPING: float = 0.85
PAGERANK_ITERATIONS: int = 15

_CONTROL_KEYWORDS: set[str] = {
    "if",
    "for",
    "while",
    "switch",
    "match",
    "catch",
    "else",
    "return",
    "sizeof",
    "do",
    "try",
}


@dataclass
class FunctionNode:
    """Represents a single function extracted from source code."""

    qualname: str
    name: str
    file_path: str
    language: Language
    line_start: int
    cyclomatic_complexity: int
    dangerous_sinks: list[str] = field(default_factory=list)
    callees: list[str] = field(default_factory=list)
    callers: list[str] = field(default_factory=list)
    pagerank: float = 0.0
    reachability_depth: int = 0
    fuzz_roi_score: float = 0.0
    _raw_call_names: list[str] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Convert the node to a JSON-serializable dictionary."""
        return {
            "qualname": self.qualname,
            "name": self.name,
            "file_path": self.file_path,
            "language": self.language,
            "line_start": self.line_start,
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "dangerous_sinks": list(self.dangerous_sinks),
            "callees": list(self.callees),
            "callers": list(self.callers),
            "pagerank": self.pagerank,
            "reachability_depth": self.reachability_depth,
            "fuzz_roi_score": self.fuzz_roi_score,
        }


@dataclass
class BlockerCandidate:
    """Represents a function that blocks high-risk downstream execution."""

    qualname: str
    file_path: str
    line_start: int
    blocked_downstream_count: int
    blocked_sink_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Convert the candidate to a JSON-serializable dictionary."""
        return {
            "qualname": self.qualname,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "blocked_downstream_count": self.blocked_downstream_count,
            "blocked_sink_count": self.blocked_sink_count,
            "reason": self.reason,
        }


@dataclass
class CallGraphReport:
    """Aggregated report of call graph analysis."""

    root_dir: str
    files_scanned: int
    total_functions: int
    total_edges: int
    ranked_targets: list[FunctionNode] = field(default_factory=list)
    frontier_blockers: list[BlockerCandidate] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert the report to a JSON-serializable dictionary."""
        return {
            "root_dir": self.root_dir,
            "files_scanned": self.files_scanned,
            "total_functions": self.total_functions,
            "total_edges": self.total_edges,
            "ranked_targets": [node.to_dict() for node in self.ranked_targets],
            "frontier_blockers": [b.to_dict() for b in self.frontier_blockers],
        }

    def to_markdown(self) -> str:
        """Render the report as a Markdown document."""
        lines: list[str] = ["# Call Graph Centrality Report", ""]
        lines.append(f"- Root directory: `{self.root_dir}`")
        lines.append(f"- Files scanned: {self.files_scanned}")
        lines.append(f"- Total functions: {self.total_functions}")
        lines.append(f"- Total edges: {self.total_edges}")
        lines.append("")

        lines.append("## Ranked Targets")
        lines.append("")
        lines.append("| Qualname | Language | Complexity | Sinks | PageRank | ROI |")
        lines.append("|----------|----------|------------|-------|----------|-----|")
        for node in self.ranked_targets:
            lines.append(
                f"| `{node.qualname}` | {node.language} | {node.cyclomatic_complexity} "
                f"| {len(node.dangerous_sinks)} | {node.pagerank:.4f} | {node.fuzz_roi_score:.3f} |"
            )
        lines.append("")

        lines.append("## Frontier Blockers")
        lines.append("")
        lines.append("| Qualname | Blocked Downstream | Blocked Sinks | Reason |")
        lines.append("|----------|--------------------|---------------|--------|")
        for blocker in self.frontier_blockers:
            lines.append(
                f"| `{blocker.qualname}` | {blocker.blocked_downstream_count} "
                f"| {blocker.blocked_sink_count} | {blocker.reason} |"
            )
        lines.append("")

        return "\n".join(lines)


def _iter_source_files(root_dir: Path, max_files: int) -> list[Path]:
    """Walk the directory tree and yield supported source files."""
    found: list[Path] = []
    for current_path, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename.endswith(SUPPORTED_EXTENSIONS):
                found.append(Path(current_path) / filename)
                if len(found) >= max_files:
                    return found
    return found


def _short_name(qualname: str) -> str:
    """Extract the short function name from a qualified name."""
    return qualname.split("::")[-1]


def _analyze_python(
    file_path: Path,
    source: str,
    all_qualnames: set[str],
) -> list[FunctionNode]:
    """Parse a Python file and extract function information."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    file_rel = str(file_path)
    functions: list[FunctionNode] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            complexity = 1
            for child in ast.walk(node):
                if isinstance(
                    child,
                    (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With),
                ):
                    complexity += 1
                elif isinstance(child, ast.BoolOp):
                    complexity += len(child.values) - 1

            sinks: list[str] = []
            for call_node in ast.walk(node):
                if isinstance(call_node, ast.Call):
                    func_name = _get_call_name(call_node.func)
                    if func_name and _matches_sink(func_name, PYTHON_DANGEROUS_SINKS):
                        sinks.append(func_name)

            raw_calls = _extract_python_raw_calls(node)
            callees = _extract_python_callees(raw_calls, all_qualnames)

            functions.append(
                FunctionNode(
                    qualname=f"{file_rel}::{node.name}",
                    name=node.name,
                    file_path=file_rel,
                    language="python",
                    line_start=node.lineno,
                    cyclomatic_complexity=complexity,
                    dangerous_sinks=sinks,
                    callees=callees,
                    _raw_call_names=raw_calls,
                )
            )

    return functions


def _get_call_name(func: ast.AST) -> str:
    """Extract the dotted name from a call node's function."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _get_call_name(func.value)
        return f"{base}.{func.attr}" if base else func.attr
    return ""


def _matches_sink(name: str, sinks: tuple[str, ...]) -> bool:
    """Check if a call name matches any dangerous sink pattern."""
    short = name.split(".")[-1]
    return any(sink in name or short == sink for sink in sinks)


def _extract_python_raw_calls(node: ast.AST) -> list[str]:
    """Return the raw call names referenced within a Python function node."""
    raw_calls: list[str] = []
    for call_node in ast.walk(node):
        if isinstance(call_node, ast.Call):
            func_name = _get_call_name(call_node.func)
            if func_name:
                raw_calls.append(func_name)
    return raw_calls


def _extract_python_callees(
    raw_calls: list[str],
    all_qualnames: set[str],
) -> list[str]:
    """Extract callee qualnames from a list of raw Python call names."""
    callees: list[str] = []
    seen: set[str] = set()

    for func_name in raw_calls:
        short = func_name.split(".")[-1]
        for qualname in all_qualnames:
            if _short_name(qualname) == short and qualname not in seen:
                callees.append(qualname)
                seen.add(qualname)

    return callees


def _analyze_textual(
    file_path: Path,
    source: str,
    language: Language,
    all_qualnames: set[str],
    sinks: tuple[str, ...],
) -> list[FunctionNode]:
    """Extract functions from C/C++/Rust/Go source using regex heuristics."""
    functions: list[FunctionNode] = []
    file_rel = str(file_path)

    function_pattern = re.compile(
        r"(?:[A-Za-z_][\w<>]*\s+)+(\w+)\s*\([^;]*\)\s*\{",
        re.MULTILINE,
    )

    for match in function_pattern.finditer(source):
        name = match.group(1)
        if name in _CONTROL_KEYWORDS:
            continue
        line_start = source.count("\n", 0, match.start()) + 1
        body_start = source.find("{", match.start())

        body_end = _find_matching_brace(source, body_start)
        body = source[body_start:body_end] if body_end != -1 else source[body_start:]

        complexity = 1
        for keyword in ("if", "for", "while", "switch", "match", "case"):
            complexity += len(re.findall(rf"\b{keyword}\b", body))

        complexity += len(re.findall(r"&&", body))
        complexity += len(re.findall(r"\|\|", body))

        detected_sinks: list[str] = []
        for sink in sinks:
            if re.search(rf"\b{re.escape(sink)}\b", body):
                detected_sinks.append(sink)

        raw_calls = re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
        callees = _extract_textual_callees(raw_calls, all_qualnames, file_rel)

        functions.append(
            FunctionNode(
                qualname=f"{file_rel}::{name}",
                name=name,
                file_path=file_rel,
                language=language,
                line_start=line_start,
                cyclomatic_complexity=complexity,
                dangerous_sinks=detected_sinks,
                callees=callees,
                _raw_call_names=raw_calls,
            )
        )

    return functions


def _find_matching_brace(source: str, open_index: int) -> int:
    """Return the index of the closing brace matching the brace at open_index."""
    depth = 0
    for i in range(open_index, len(source)):
        char = source[i]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _extract_textual_callees(
    raw_calls: list[str],
    all_qualnames: set[str],
    file_rel: str,
) -> list[str]:
    """Extract callee qualnames from a list of raw textual call names."""
    callees: list[str] = []
    seen: set[str] = set()

    for callee_short in raw_calls:
        for qualname in all_qualnames:
            if _short_name(qualname) == callee_short and qualname not in seen:
                callees.append(qualname)
                seen.add(qualname)

    return callees


def _build_call_graph(nodes: list[FunctionNode]) -> None:
    """Populate caller relationships and compute centrality metrics."""
    by_qualname: dict[str, FunctionNode] = {node.qualname: node for node in nodes}

    for node in nodes:
        node.callers = []

    for node in nodes:
        for callee_qualname in node.callees:
            if callee_qualname in by_qualname:
                by_qualname[callee_qualname].callers.append(node.qualname)

    _compute_pagerank(nodes)
    _compute_reachability(nodes)
    _compute_roi_scores(nodes)


def _compute_pagerank(nodes: list[FunctionNode]) -> None:
    """Run deterministic PageRank over the call graph."""
    by_qualname: dict[str, FunctionNode] = {node.qualname: node for node in nodes}
    node_ids = list(by_qualname.keys())
    index_map = {qid: i for i, qid in enumerate(node_ids)}
    n = len(node_ids)

    pagerank = [1.0 / n] * n if n > 0 else []

    for _ in range(PAGERANK_ITERATIONS):
        new_pagerank = [0.0] * n
        for i, qid in enumerate(node_ids):
            node = by_qualname[qid]
            out_degree = len(node.callees)
            if out_degree == 0:
                new_pagerank[i] += pagerank[i]
            else:
                contribution = pagerank[i] / out_degree
                for callee in node.callees:
                    if callee in index_map:
                        new_pagerank[index_map[callee]] += contribution

        for i in range(n):
            new_pagerank[i] = (1 - PAGERANK_DAMPING) / n + PAGERANK_DAMPING * new_pagerank[i]

        pagerank = new_pagerank

    for i, qid in enumerate(node_ids):
        by_qualname[qid].pagerank = pagerank[i]


def _compute_reachability(nodes: list[FunctionNode]) -> None:
    """Compute downstream reachability depth and sink counts via BFS."""
    by_qualname: dict[str, FunctionNode] = {node.qualname: node for node in nodes}

    for node in nodes:
        visited: set[str] = set()
        queue: deque[str] = deque()
        max_depth = 0
        sink_count = 0

        for callee in node.callees:
            if callee in by_qualname and callee not in visited:
                queue.append(callee)
                visited.add(callee)

        while queue:
            level_size = len(queue)
            for _ in range(level_size):
                current = queue.popleft()
                current_node = by_qualname.get(current)
                if current_node is None:
                    continue

                if current_node.dangerous_sinks:
                    sink_count += len(current_node.dangerous_sinks)

                for callee in current_node.callees:
                    if callee in by_qualname and callee not in visited:
                        visited.add(callee)
                        queue.append(callee)

            max_depth += 1

        node.reachability_depth = max_depth
        node._blocked_sink_count = sink_count  # type: ignore[attr-defined]


def _compute_roi_scores(nodes: list[FunctionNode]) -> None:
    """Compute the fuzzing ROI score for each function."""
    for node in nodes:
        sink_count = getattr(node, "_blocked_sink_count", 0)
        score = (
            node.cyclomatic_complexity
            + len(node.dangerous_sinks)
            + sink_count
            + node.pagerank
        )
        node.fuzz_roi_score = round(score, 3)


def _identify_frontier_blockers(nodes: list[FunctionNode]) -> list[BlockerCandidate]:
    """Identify functions that block high-risk downstream execution."""
    by_qualname: dict[str, FunctionNode] = {node.qualname: node for node in nodes}
    blockers: list[BlockerCandidate] = []

    for node in nodes:
        if node.cyclomatic_complexity >= 2 and (
            node.reachability_depth >= 1
        ):
            sink_count = getattr(node, "_blocked_sink_count", 0)
            if sink_count < 1:
                continue
            reason = (
                f"High complexity ({node.cyclomatic_complexity}) blocks "
                f"{node.reachability_depth} downstream levels including "
                f"{sink_count} dangerous sinks"
            )
            blockers.append(
                BlockerCandidate(
                    qualname=node.qualname,
                    file_path=node.file_path,
                    line_start=node.line_start,
                    blocked_downstream_count=node.reachability_depth,
                    blocked_sink_count=sink_count,
                    reason=reason,
                )
            )

    blockers.sort(
        key=lambda b: (
            b.blocked_sink_count,
            b.blocked_downstream_count,
            by_qualname[b.qualname].cyclomatic_complexity,
        ),
        reverse=True,
    )

    return blockers


def build_callgraph_report(root_dir: Path, *, max_files: int = 300) -> CallGraphReport:
    """Build a call graph report from a directory of source files."""
    root_dir = Path(root_dir).resolve()
    files = _iter_source_files(root_dir, max_files)

    nodes: list[FunctionNode] = []
    all_qualnames: set[str] = set()

    for file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeDecodeError):
            continue

        suffix = file_path.suffix
        if suffix == ".py":
            for node in _analyze_python(file_path, source, all_qualnames):
                nodes.append(node)
                all_qualnames.add(node.qualname)
        elif suffix in (".c", ".h"):
            for node in _analyze_textual(
                file_path, source, "c", all_qualnames, C_DANGEROUS_SINKS
            ):
                nodes.append(node)
                all_qualnames.add(node.qualname)
        elif suffix in (".cc", ".cpp"):
            for node in _analyze_textual(
                file_path, source, "cpp", all_qualnames, C_DANGEROUS_SINKS
            ):
                nodes.append(node)
                all_qualnames.add(node.qualname)
        elif suffix == ".rs":
            for node in _analyze_textual(
                file_path, source, "rust", all_qualnames, C_DANGEROUS_SINKS
            ):
                nodes.append(node)
                all_qualnames.add(node.qualname)
        elif suffix == ".go":
            for node in _analyze_textual(
                file_path, source, "go", all_qualnames, C_DANGEROUS_SINKS
            ):
                nodes.append(node)
                all_qualnames.add(node.qualname)

    by_short: dict[str, list[str]] = {}
    for node in nodes:
        by_short.setdefault(_short_name(node.qualname), []).append(node.qualname)

    for node in nodes:
        resolved: list[str] = []
        seen: set[str] = set()
        for callee_short in node._raw_call_names:
            candidates = by_short.get(callee_short)
            if not candidates:
                continue
            match = None
            for candidate in candidates:
                if candidate == node.qualname:
                    continue
                if candidate.startswith(node.file_path + "::"):
                    match = candidate
                    break
            if match is None:
                match = candidates[0]
            if match not in seen:
                resolved.append(match)
                seen.add(match)
        node.callees = resolved

    _build_call_graph(nodes)

    ranked_targets = sorted(nodes, key=lambda n: n.fuzz_roi_score, reverse=True)
    frontier_blockers = _identify_frontier_blockers(nodes)

    total_edges = sum(len(node.callees) for node in nodes)

    return CallGraphReport(
        root_dir=str(root_dir),
        files_scanned=len(files),
        total_functions=len(nodes),
        total_edges=total_edges,
        ranked_targets=ranked_targets,
        frontier_blockers=frontier_blockers,
    )
