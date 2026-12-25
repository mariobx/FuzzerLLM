"""Static spatial range-violation and branch-constraint analyzer.

Combines RamFuzz (ASE 2026) spatial valid-range violation discovery with
HLPFuzz (USENIX Security 2025) hybrid centrality branch-constraint extraction
across C/C++, Python, Go, Rust, and JS/TS.
"""

from __future__ import annotations

import ast
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

HazardKind = Literal[
    "buffer_bounds",
    "integer_overflow",
    "signed_unsigned_cast",
    "null_deref",
    "magic_branch_guard",
    "unsafe_slice",
    "format_string",
    "unchecked_alloc",
]

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "tests",
}

_SUPPORTED_EXTS = {
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".py",
    ".go",
    ".rs",
    ".js",
    ".ts",
}


@dataclass
class RangeViolationHint:
    """A single detected range-violation or branch-constraint hazard."""

    file: str
    line: int
    function: str
    language: str
    hazard_kind: HazardKind
    risk_score: float
    centrality_score: float
    expression: str
    boundary_values: list[str]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "language": self.language,
            "hazard_kind": self.hazard_kind,
            "risk_score": self.risk_score,
            "centrality_score": self.centrality_score,
            "expression": self.expression,
            "boundary_values": list(self.boundary_values),
            "rationale": self.rationale,
        }


@dataclass
class TargetRangeProfile:
    """Aggregated range-violation profile for a source tree."""

    source_root: str
    files_scanned: int
    hints: list[RangeViolationHint]
    priority_seeds: list[bytes]
    dictionary_tokens: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_root": self.source_root,
            "files_scanned": self.files_scanned,
            "hints": [h.to_dict() for h in self.hints],
            "priority_seeds": [s.hex() for s in self.priority_seeds],
            "dictionary_tokens": list(self.dictionary_tokens),
        }


def _detect_language(ext: str) -> str:
    if ext in (".c", ".h", ".cc", ".cpp"):
        return "c_cpp"
    if ext == ".py":
        return "python"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    if ext in (".js", ".ts"):
        return "js_ts"
    return "unknown"


def _compute_centrality(lines: list[str]) -> float:
    """Approximate hybrid centrality: branch density + call fan-in, normalized to 0..1."""
    branch_count = 0
    call_count = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue
        if any(kw in stripped for kw in ("if ", "else", "for ", "while ", "switch", "match ", "case ")):
            branch_count += 1
        if re.search(r"\w+\s*\(", stripped):
            call_count += 1
    total = branch_count + call_count
    if total == 0:
        return 0.0
    score = (branch_count * 0.6 + call_count * 0.4) / total
    return min(1.0, max(0.0, score))


def _extract_function_name_c_like(lines: list[str], line_idx: int) -> str:
    """Walk backwards to find the enclosing function name for C/C++/Go/Rust/JS/TS."""
    func_re = re.compile(
        r"^\s*(?:static\s+|extern\s+|inline\s+|export\s+|pub\s+|fn\s+|func\s+|function\s+)?"
        r"(?:\w+\s+)*\w+\s*\("
    )
    for i in range(line_idx, -1, -1):
        line = lines[i].strip()
        if not line or line.startswith("//") or line.startswith("/*") or line.startswith("*"):
            continue
        m = func_re.match(line)
        if m:
            name_match = re.search(r"(\w+)\s*\(", line)
            if name_match:
                return name_match.group(1)
        if line.startswith("}") or line.startswith(")"):
            continue
        if line.endswith("{") or line.endswith("("):
            continue
        if re.match(r"^(?:#include|#!|use\s|import\s|package\s|module\s)", line):
            continue
        if re.match(r"^(?:\w+\s+)+\w+\s*\(", line):
            name_match = re.search(r"(\w+)\s*\(", line)
            if name_match:
                return name_match.group(1)
    return "<unknown>"


def _extract_function_name_python(tree: ast.AST, line_no: int) -> str:
    """Find the enclosing function/class method name for a given line in a Python AST."""
    best_name = "<module>"
    best_depth = -1
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line_no <= (node.end_lineno or node.lineno):
            depth = 0
            for parent in ast.walk(tree):
                if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) and parent.lineno <= node.lineno and (parent.end_lineno or parent.lineno) >= (node.end_lineno or node.lineno):
                    depth += 1
            if depth > best_depth:
                best_depth = depth
                best_name = node.name
    return best_name


def _analyze_c_cpp(lines: list[str], file_path: Path, language: str) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    memcpy_re = re.compile(r"\b(memcpy|memmove|strcpy|strncpy|sprintf|snprintf|read|recv)\s*\(")
    malloc_arith_re = re.compile(r"\b(malloc|calloc|realloc)\s*\([^)]*[\*\+]")
    cast_re = re.compile(r"\((?:size_t|unsigned|uint\d+_t)\)\s*\w+")
    neg_check_re = re.compile(r"\w+\s*<\s*0\b")
    magic_re = re.compile(r'\b(memcmp|strncmp)\s*\([^,]+,\s*"([^"]+)"')
    hex_magic_re = re.compile(r"==\s*0x[0-9a-fA-F]{4,}")
    printf_var_re = re.compile(r"\bprintf\s*\(\s*([a-zA-Z_]\w*)\s*\)")

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        func = _extract_function_name_c_like(lines, idx)
        line_no = idx + 1

        if memcpy_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=9.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1", "65536"],
                    rationale="Memory copy/read function with potential out-of-bounds access",
                )
            )
        if malloc_arith_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="integer_overflow",
                    risk_score=9.2,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "0x7fffffff", "0xffffffff", "0x100000000"],
                    rationale="Allocation with arithmetic that may overflow size_t",
                )
            )
        if cast_re.search(stripped) or neg_check_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="signed_unsigned_cast",
                    risk_score=8.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["-1", "-2147483648", "0"],
                    rationale="Signed-to-unsigned cast or negative check that may wrap",
                )
            )
        m = magic_re.search(stripped)
        if m:
            literal = m.group(2)
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="magic_branch_guard",
                    risk_score=7.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=[literal],
                    rationale=f"Magic byte guard comparing against literal '{literal}'",
                )
            )
        m = hex_magic_re.search(stripped)
        if m:
            hex_val = m.group(0).split("==")[1].strip()
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="magic_branch_guard",
                    risk_score=7.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=[hex_val],
                    rationale=f"Hex magic constant guard {hex_val}",
                )
            )
        m = printf_var_re.search(stripped)
        if m:
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="format_string",
                    risk_score=8.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["%s%s%s%n", "%x%x%x%x"],
                    rationale="printf with non-literal format string",
                )
            )
    return hints


def _analyze_python(tree: ast.AST, lines: list[str], file_path: Path, language: str) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    for node in ast.walk(tree):
        line_no = getattr(node, "lineno", 0)
        if line_no == 0:
            continue
        func = _extract_function_name_python(tree, line_no)
        expr = lines[line_no - 1].strip() if line_no <= len(lines) else ""

        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in ("unpack", "unpack_from", "pack", "pack_into"):
                hints.append(
                    RangeViolationHint(
                        file=rel_file,
                        line=line_no,
                        function=func,
                        language=language,
                        hazard_kind="buffer_bounds",
                        risk_score=8.5,
                        centrality_score=centrality,
                        expression=expr,
                        boundary_values=["0", "1", "len-1", "len", "len+1"],
                        rationale="struct.unpack/pack with potential size mismatch",
                    )
                )
            if func_name == "from_bytes":
                hints.append(
                    RangeViolationHint(
                        file=rel_file,
                        line=line_no,
                        function=func,
                        language=language,
                        hazard_kind="integer_overflow",
                        risk_score=8.0,
                        centrality_score=centrality,
                        expression=expr,
                        boundary_values=["0", "0x7fffffff", "0xffffffff"],
                        rationale="int.from_bytes with potential overflow",
                    )
                )
            if func_name in ("startswith", "endswith"):
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, bytes):
                        hints.append(
                            RangeViolationHint(
                                file=rel_file,
                                line=line_no,
                                function=func,
                                language=language,
                                hazard_kind="magic_branch_guard",
                                risk_score=7.5,
                                centrality_score=centrality,
                                expression=expr,
                                boundary_values=[repr(arg.value)],
                                rationale=f"Magic bytes guard {repr(arg.value)}",
                            )
                        )
        if isinstance(node, ast.Compare):
            for comp in node.comparators:
                if isinstance(comp, ast.Constant) and isinstance(comp.value, bytes):
                    hints.append(
                        RangeViolationHint(
                            file=rel_file,
                            line=line_no,
                            function=func,
                            language=language,
                            hazard_kind="magic_branch_guard",
                            risk_score=7.5,
                            centrality_score=centrality,
                            expression=expr,
                            boundary_values=[repr(comp.value)],
                            rationale=f"Magic bytes comparison {repr(comp.value)}",
                        )
                    )
                if isinstance(comp, ast.Constant) and isinstance(comp.value, int):
                    hex_str = hex(comp.value)
                    if len(hex_str) >= 6:
                        hints.append(
                            RangeViolationHint(
                                file=rel_file,
                                line=line_no,
                                function=func,
                                language=language,
                                hazard_kind="magic_branch_guard",
                                risk_score=7.5,
                                centrality_score=centrality,
                                expression=expr,
                                boundary_values=[hex_str],
                                rationale=f"Hex magic constant {hex_str}",
                            )
                        )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.LShift):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="integer_overflow",
                    risk_score=8.0,
                    centrality_score=centrality,
                    expression=expr,
                    boundary_values=["0", "0x7fffffff", "0xffffffff"],
                    rationale="Left shift that may overflow integer range",
                )
            )
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):
                hints.append(
                    RangeViolationHint(
                        file=rel_file,
                        line=line_no,
                        function=func,
                        language=language,
                        hazard_kind="unsafe_slice",
                        risk_score=7.0,
                        centrality_score=centrality,
                        expression=expr,
                        boundary_values=["0", "len-1", "len", "len+1"],
                        rationale="Slice indexing with potential out-of-bounds",
                    )
                )
            elif isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
                hints.append(
                    RangeViolationHint(
                        file=rel_file,
                        line=line_no,
                        function=func,
                        language=language,
                        hazard_kind="buffer_bounds",
                        risk_score=7.5,
                        centrality_score=centrality,
                        expression=expr,
                        boundary_values=["0", "len-1", "len", "len+1"],
                        rationale="Byte/integer indexing with potential out-of-bounds",
                    )
                )
    return hints


def _analyze_go(lines: list[str], file_path: Path, language: str) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    unsafe_ptr_re = re.compile(r"\bunsafe\.Pointer\b")
    copy_re = re.compile(r"\bcopy\s*\(")
    make_byte_re = re.compile(r"\bmake\s*\(\s*\[\]byte\s*,")
    slice_re = re.compile(r"\w+\s*\[\s*\w+\s*:\s*\w+\s*\]")
    bytes_equal_re = re.compile(r"\bbytes\.(Equal|HasPrefix|HasSuffix)\s*\(")
    magic_literal_re = re.compile(r'"([^"]+)"')

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        func = _extract_function_name_c_like(lines, idx)
        line_no = idx + 1

        if unsafe_ptr_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=9.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="unsafe.Pointer bypasses bounds checking",
                )
            )
        if copy_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=8.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="copy() with potential size mismatch",
                )
            )
        if make_byte_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="unchecked_alloc",
                    risk_score=8.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "0x7fffffff", "0xffffffff"],
                    rationale="make([]byte, n) with unchecked size",
                )
            )
        if slice_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="unsafe_slice",
                    risk_score=7.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "len-1", "len", "len+1"],
                    rationale="Slice indexing with potential out-of-bounds",
                )
            )
        if bytes_equal_re.search(stripped):
            m = magic_literal_re.search(stripped)
            literal = m.group(1) if m else ""
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="magic_branch_guard",
                    risk_score=7.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=[literal] if literal else [],
                    rationale="bytes.Equal/HasPrefix magic guard",
                )
            )
    return hints


def _analyze_rust(lines: list[str], file_path: Path, language: str) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    unsafe_block_re = re.compile(r"\bunsafe\s*\{")
    get_unchecked_re = re.compile(r"\.get_unchecked\s*\(")
    from_raw_re = re.compile(r"\bfrom_raw_parts\s*\(")
    as_usize_re = re.compile(r"\bas\s+usize\b")
    starts_with_re = re.compile(r"\.starts_with\s*\(\s*b\"([^\"]+)\"")

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        func = _extract_function_name_c_like(lines, idx)
        line_no = idx + 1

        if unsafe_block_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=9.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="unsafe block bypasses Rust bounds checking",
                )
            )
        if get_unchecked_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=8.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "len-1", "len", "len+1"],
                    rationale="get_unchecked skips bounds verification",
                )
            )
        if from_raw_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=8.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="from_raw_parts with unchecked length",
                )
            )
        if as_usize_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="signed_unsigned_cast",
                    risk_score=8.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["-1", "-2147483648", "0"],
                    rationale="as usize cast may wrap negative values",
                )
            )
        m = starts_with_re.search(stripped)
        if m:
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="magic_branch_guard",
                    risk_score=7.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=[m.group(1)],
                    rationale=f"starts_with magic bytes guard '{m.group(1)}'",
                )
            )
    return hints


def _analyze_js_ts(lines: list[str], file_path: Path, language: str) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    alloc_unsafe_re = re.compile(r"\bBuffer\.allocUnsafe\s*\(")
    data_view_re = re.compile(r"\bnew\s+DataView\s*\(")
    subarray_re = re.compile(r"\.subarray\s*\(")
    eval_re = re.compile(r"\b(eval|Function)\s*\(")

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        func = _extract_function_name_c_like(lines, idx)
        line_no = idx + 1

        if alloc_unsafe_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="unchecked_alloc",
                    risk_score=8.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "0x7fffffff", "0xffffffff"],
                    rationale="Buffer.allocUnsafe with unchecked size",
                )
            )
        if data_view_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=8.0,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="DataView with potential out-of-bounds access",
                )
            )
        if subarray_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="unsafe_slice",
                    risk_score=7.5,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "len-1", "len", "len+1"],
                    rationale="TypedArray.subarray with potential out-of-bounds",
                )
            )
        if eval_re.search(stripped):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="buffer_bounds",
                    risk_score=8.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=["0", "1", "len-1", "len", "len+1"],
                    rationale="eval/Function with untrusted input",
                )
            )
    return hints


def analyze_file_range_hazards(
    file_path: Path,
    source_root: Path | None = None,
) -> list[RangeViolationHint]:
    """Analyze a single source file for range-violation and branch-constraint hazards."""
    ext = file_path.suffix.lower()
    language = _detect_language(ext)
    if language == "unknown":
        return []

    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    lines = text.splitlines()

    if language == "python":
        try:
            tree = ast.parse(text, filename=str(file_path))
        except SyntaxError:
            return []
        return _analyze_python(tree, lines, file_path, language)

    if language == "c_cpp":
        return _analyze_c_cpp(lines, file_path, language)
    if language == "go":
        return _analyze_go(lines, file_path, language)
    if language == "rust":
        return _analyze_rust(lines, file_path, language)
    if language == "js_ts":
        return _analyze_js_ts(lines, file_path, language)

    return []


def _synthesize_priority_seeds(hints: list[RangeViolationHint]) -> list[bytes]:
    """Synthesize deduplicated boundary/magic seed bytes from top hints."""
    seeds: list[bytes] = []
    seen: set[bytes] = set()

    def _add_seed(b: bytes) -> None:
        if b not in seen:
            seen.add(b)
            seeds.append(b)

    # Standard boundary integers
    _add_seed(struct.pack("<i", 0))
    _add_seed(struct.pack("<i", -1))
    _add_seed(struct.pack("<I", 0x7FFFFFFF))
    _add_seed(struct.pack("<I", 0xFFFFFFFF))
    _add_seed(struct.pack("<Q", 0x100000000))

    for hint in hints:
        for bv in hint.boundary_values:
            try:
                if bv.startswith("0x"):
                    val = int(bv, 16)
                    if val <= 0xFFFFFFFF:
                        _add_seed(struct.pack("<I", val))
                    else:
                        _add_seed(struct.pack("<Q", val))
                elif bv.lstrip("-").isdigit():
                    val = int(bv)
                    if -0x80000000 <= val <= 0x7FFFFFFF:
                        _add_seed(struct.pack("<i", val))
                    else:
                        _add_seed(struct.pack("<q", val))
                elif bv.startswith("b'") or bv.startswith('b"') or bv.startswith('"'):
                    raw = bv[1:-1].encode("utf-8", errors="replace")
                    _add_seed(raw)
            except (ValueError, struct.error):
                continue
    return seeds


def _synthesize_dictionary_tokens(hints: list[RangeViolationHint]) -> list[str]:
    """Generate AFL++/libFuzzer dictionary token lines from discovered magic guards and boundaries."""
    tokens: list[str] = []
    seen: set[str] = set()

    def _add_token(t: str) -> None:
        if t not in seen:
            seen.add(t)
            tokens.append(t)

    for hint in hints:
        if hint.hazard_kind == "magic_branch_guard":
            for bv in hint.boundary_values:
                if bv:
                    _add_token(f'"{bv}"')
        if hint.hazard_kind in ("buffer_bounds", "integer_overflow", "unchecked_alloc"):
            for bv in hint.boundary_values:
                if bv.lstrip("-").isdigit() or bv.startswith("0x"):
                    _add_token(f'"{bv}"')
    return tokens


def analyze_project_range_violations(
    source_root: Path,
    *,
    max_files: int = 200,
    max_hints: int = 100,
) -> TargetRangeProfile:
    """Walk a source tree, collect range-violation hints, and build a target profile."""
    all_hints: list[RangeViolationHint] = []
    files_scanned = 0

    for path in sorted(source_root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in _SUPPORTED_EXTS:
            continue
        parts = set(path.parts)
        if parts & _SKIP_DIRS:
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if files_scanned >= max_files:
            break
        files_scanned += 1
        hints = analyze_file_range_hazards(path, source_root)
        all_hints.extend(hints)

    # Rank by -(risk_score * (0.5 + 0.5 * centrality_score))
    all_hints.sort(key=lambda h: -(h.risk_score * (0.5 + 0.5 * h.centrality_score)))
    all_hints = all_hints[:max_hints]

    priority_seeds = _synthesize_priority_seeds(all_hints)
    dictionary_tokens = _synthesize_dictionary_tokens(all_hints)

    return TargetRangeProfile(
        source_root=str(source_root),
        files_scanned=files_scanned,
        hints=all_hints,
        priority_seeds=priority_seeds,
        dictionary_tokens=dictionary_tokens,
    )
