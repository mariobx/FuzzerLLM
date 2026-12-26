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

Language = Literal["python", "c", "cpp", "rust", "go", "kotlin", "swift"]

SUPPORTED_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".rs",
    ".go",
    ".kt",
    ".kts",
    ".swift",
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

KOTLIN_DANGEROUS_SINKS: tuple[str, ...] = (
    "Runtime.getRuntime",
    "exec",
    "ProcessBuilder",
    "System.load",
    "System.loadLibrary",
    "Class.forName",
    "ObjectInputStream",
    "readObject",
    "Unsafe",
    "setAccessible",
    "eval",
    "Arrays.copyOf",
)

SWIFT_DANGEROUS_SINKS: tuple[str, ...] = (
    "UnsafeMutablePointer",
    "UnsafePointer",
    "UnsafeRawPointer",
    "UnsafeMutableRawPointer",
    "unsafeBitCast",
    "withUnsafeBytes",
    "withUnsafeMutableBytes",
    "withUnsafePointer",
    "withUnsafeMutablePointer",
    "memcpy",
    "strcpy",
    "system",
    "popen",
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
    "func",
    "fun",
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


def _analyze_kotlin(
    file_path: Path,
    source: str,
    all_qualnames: set[str],
) -> list[FunctionNode]:
    """Extract functions from Kotlin source using regex heuristics."""
    functions: list[FunctionNode] = []
    file_rel = str(file_path)

    function_pattern = re.compile(
        r"\bfun\s+(?:[A-Za-z_][\w<>.\s]*\.)?([A-Za-z_]\w*)\s*\(",
        re.MULTILINE,
    )

    for match in function_pattern.finditer(source):
        name = match.group(1)
        if name in _CONTROL_KEYWORDS:
            continue
        line_start = source.count("\n", 0, match.start()) + 1
        body_start = source.find("{", match.start())

        if body_start == -1:
            body = ""
        else:
            body_end = _find_matching_brace(source, body_start)
            body = source[body_start:body_end] if body_end != -1 else source[body_start:]

        complexity = 1
        for keyword in ("if", "for", "while", "when", "catch"):
            complexity += len(re.findall(rf"\b{keyword}\b", body))

        complexity += len(re.findall(r"&&", body))
        complexity += len(re.findall(r"\|\|", body))

        detected_sinks: list[str] = []
        for sink in KOTLIN_DANGEROUS_SINKS:
            if re.search(rf"\b{re.escape(sink)}\b", body):
                detected_sinks.append(sink)

        raw_calls = re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
        callees = _extract_textual_callees(raw_calls, all_qualnames, file_rel)

        functions.append(
            FunctionNode(
                qualname=f"{file_rel}::{name}",
                name=name,
                file_path=file_rel,
                language="kotlin",
                line_start=line_start,
                cyclomatic_complexity=complexity,
                dangerous_sinks=detected_sinks,
                callees=callees,
                _raw_call_names=raw_calls,
            )
        )

    return functions


def _analyze_swift(
    file_path: Path,
    source: str,
    all_qualnames: set[str],
) -> list[FunctionNode]:
    """Extract functions from Swift source using regex heuristics."""
    functions: list[FunctionNode] = []
    file_rel = str(file_path)

    function_pattern = re.compile(
        r"\bfunc\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(",
        re.MULTILINE,
    )

    for match in function_pattern.finditer(source):
        name = match.group(1)
        if name in _CONTROL_KEYWORDS:
            continue
        line_start = source.count("\n", 0, match.start()) + 1
        body_start = source.find("{", match.start())

        if body_start == -1:
            body = ""
        else:
            body_end = _find_matching_brace(source, body_start)
            body = source[body_start:body_end] if body_end != -1 else source[body_start:]

        complexity = 1
        for keyword in ("if", "for", "while", "switch", "case", "catch", "guard"):
            complexity += len(re.findall(rf"\b{keyword}\b", body))

        complexity += len(re.findall(r"&&", body))
        complexity += len(re.findall(r"\|\|", body))

        detected_sinks: list[str] = []
        for sink in SWIFT_DANGEROUS_SINKS:
            if re.search(rf"\b{re.escape(sink)}\b", body):
                detected_sinks.append(sink)

        raw_calls = re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
        callees = _extract_textual_callees(raw_calls, all_qualnames, file_rel)

        functions.append(
            FunctionNode(
                qualname=f"{file_rel}::{name}",
                name=name,
                file_path=file_rel,
                language="swift",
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
            if qualname == f"{file_rel}::{callee_short}":
                if qualname not in seen:
                    callees.append(qualname)
                    seen.add(qualname)
                continue
            if _short_name(qualname) == callee_short and qualname not in seen:
                callees.append(qualname)
                seen.add(qualname)

    return callees


def _language_for_file(path: Path) -> Language | None:
    """Determine language from file extension."""
    suffix = path.suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in (".c", ".h"):
        return "c"
    if suffix in (".cc", ".cpp"):
        return "cpp"
    if suffix == ".rs":
        return "rust"
    if suffix == ".go":
        return "go"
    if suffix in (".kt", ".kts"):
        return "kotlin"
    if suffix == ".swift":
        return "swift"
    return None


def _extract_file_functions(
    file_path: Path,
    source: str,
    all_qualnames: set[str],
) -> list[FunctionNode]:
    """Extract functions from a single file based on its language."""
    language = _language_for_file(file_path)
    if language is None:
        return []
    if language == "python":
        return _analyze_python(file_path, source, all_qualnames)
    if language in ("c", "cpp", "rust", "go"):
        return _analyze_textual(file_path, source, language, all_qualnames, C_DANGEROUS_SINKS)
    if language == "kotlin":
        return _analyze_kotlin(file_path, source, all_qualnames)
    if language == "swift":
        return _analyze_swift(file_path, source, all_qualnames)
    return []


def _compute_pagerank(
    nodes: dict[str, FunctionNode],
    edges: dict[str, list[str]],
) -> None:
    """Compute PageRank over function nodes, storing results on the nodes."""
    n = len(nodes)
    if n == 0:
        return

    rank: dict[str, float] = {q: 1.0 / n for q in nodes}

    for _ in range(PAGERANK_ITERATIONS):
        new_rank: dict[str, float] = {q: (1.0 - PAGERANK_DAMPING) / n for q in nodes}
        dangling_sum = 0.0

        for qualname, callees in edges.items():
            if qualname not in nodes:
                continue
            if not callees:
                dangling_sum += rank.get(qualname, 0.0)
                continue
            share = PAGERANK_DAMPING * rank.get(qualname, 0.0) / len(callees)
            for callee in callees:
                if callee in new_rank:
                    new_rank[callee] += share

        dangling_share = PAGERANK_DAMPING * dangling_sum / n
        for q in new_rank:
            new_rank[q] += dangling_share

        rank = new_rank

    for qualname, node in nodes.items():
        node.pagerank = rank.get(qualname, 0.0)


def _compute_roi_scores(nodes: dict[str, FunctionNode]) -> None:
    """Compute fuzz ROI scores combining complexity, sinks, and centrality."""
    for node in nodes.values():
        node.fuzz_roi_score = (
            (node.pagerank * 10.0)
            + (len(node.dangerous_sinks) * 3.0)
            + (node.cyclomatic_complexity * 0.5)
        )


def _compute_reachability(nodes: dict[str, FunctionNode]) -> None:
    """Compute reachability depth via BFS from entry points (no callers)."""
    roots = [q for q, node in nodes.items() if not node.callers]
    if not roots:
        roots = list(nodes.keys())

    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque((q, 0) for q in roots)
    while queue:
        qualname, depth = queue.popleft()
        if qualname in visited:
            continue
        visited.add(qualname)
        node = nodes.get(qualname)
        if node is None:
            continue
        if depth < node.reachability_depth or node.reachability_depth == 0:
            node.reachability_depth = depth
        for callee in node.callees:
            if callee in nodes and callee not in visited:
                queue.append((callee, depth + 1))


def _find_frontier_blockers(nodes: dict[str, FunctionNode]) -> list[BlockerCandidate]:
    """Identify functions that block high-risk downstream execution."""
    # Map each node to the set of sink-bearing nodes reachable from it.
    reachable_sinks: dict[str, set[str]] = {}
    reachable_nodes: dict[str, set[str]] = {}

    for qualname in nodes:
        seen: set[str] = set()
        stack = [qualname]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            node = nodes.get(current)
            if node is None:
                continue
            for callee in node.callees:
                if callee in nodes and callee not in seen:
                    stack.append(callee)

        reachable_nodes[qualname] = seen - {qualname}
        sink_set = {
            q
            for q in seen
            if q in nodes and nodes[q].dangerous_sinks
        }
        reachable_sinks[qualname] = sink_set

    blockers: list[BlockerCandidate] = []
    for qualname, node in nodes.items():
        if node.dangerous_sinks:
            continue
        downstream_nodes = reachable_nodes.get(qualname, set())
        downstream_sinks = reachable_sinks.get(qualname, set())
        if not downstream_sinks:
            continue

        # A frontier blocker is a node whose immediate callees cover the sinks
        # and which is relatively close to its callers.
        blockers.append(
            BlockerCandidate(
                qualname=qualname,
                file_path=node.file_path,
                line_start=node.line_start,
                blocked_downstream_count=len(downstream_nodes),
                blocked_sink_count=len(downstream_sinks),
                reason=(
                    f"Blocks {len(downstream_sinks)} sink(s) across "
                    f"{len(downstream_nodes)} downstream function(s)"
                ),
            )
        )

    blockers.sort(
        key=lambda b: (-b.blocked_sink_count, -b.blocked_downstream_count, b.qualname)
    )
    return blockers


def prioritize_frontier_blockers(
    report: CallGraphReport,
    *,
    max_items: int = 8,
) -> list[BlockerCandidate]:
    """Rank frontier blockers using hybrid centrality scoring.

    Combines blocked sink count, blocked downstream count, and PageRank
    centrality of the blocker itself to prioritize frontier candidates.
    """
    pagerank_by_name: dict[str, float] = {
        node.qualname: node.pagerank for node in report.ranked_targets
    }

    def _score(blocker: BlockerCandidate) -> float:
        return (
            (blocker.blocked_sink_count * 3.0)
            + (blocker.blocked_downstream_count * 1.0)
            + (pagerank_by_name.get(blocker.qualname, 0.0) * 10.0)
        )

    return sorted(
        report.frontier_blockers,
        key=lambda b: (-_score(b), b.qualname),
    )[:max_items]


def build_callgraph_report(
    root_dir: str | Path,
    *,
    max_files: int = 5000,
    max_targets: int = 50,
) -> CallGraphReport:
    """Build a full call graph report for the source tree at root_dir."""
    root_path = Path(root_dir)
    if not root_path.exists():
        return CallGraphReport(
            root_dir=str(root_path),
            files_scanned=0,
            total_functions=0,
            total_edges=0,
        )

    source_files = _iter_source_files(root_path, max_files)

    # First pass: read all sources.
    sources: dict[Path, str] = {}
    for path in source_files:
        try:
            sources[path] = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

    # Collect all qualnames first so textual callers can resolve.
    preliminary_nodes: list[FunctionNode] = []
    for path, source in sources.items():
        preliminary_nodes.extend(_extract_file_functions(path, source, set()))

    all_qualnames: set[str] = {node.qualname for node in preliminary_nodes}

    # Second pass: resolve callees now that we know all qualnames.
    all_nodes: list[FunctionNode] = []
    for path, source in sources.items():
        all_nodes.extend(_extract_file_functions(path, source, all_qualnames))

    nodes_by_qualname: dict[str, FunctionNode] = {
        node.qualname: node for node in all_nodes
    }

    # Build edges and callers.
    edges: dict[str, list[str]] = {}
    for qualname, node in nodes_by_qualname.items():
        edges[qualname] = list(dict.fromkeys(node.callees))
        for callee in edges[qualname]:
            callee_node = nodes_by_qualname.get(callee)
            if callee_node is not None and qualname not in callee_node.callers:
                callee_node.callers.append(qualname)

    total_edges = sum(len(c) for c in edges.values())

    _compute_pagerank(nodes_by_qualname, edges)
    _compute_reachability(nodes_by_qualname)
    _compute_roi_scores(nodes_by_qualname)

    ranked = sorted(
        nodes_by_qualname.values(),
        key=lambda n: (-n.fuzz_roi_score, n.qualname),
    )[:max_targets]

    blockers = _find_frontier_blockers(nodes_by_qualname)

    return CallGraphReport(
        root_dir=str(root_path),
        files_scanned=len(sources),
        total_functions=len(nodes_by_qualname),
        total_edges=total_edges,
        ranked_targets=ranked,
        frontier_blockers=blockers,
    )