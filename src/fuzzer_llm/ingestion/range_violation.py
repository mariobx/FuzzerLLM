"""Static spatial range-violation and branch-constraint analyzer.

Combines RamFuzz (ASE 2026) spatial valid-range violation discovery with
HLPFuzz (USENIX Security 2025) hybrid centrality branch-constraint extraction
across C/C++, Python, Go, Rust, JS/TS, Kotlin, and Swift.
"""

from __future__ import annotations

import ast
import os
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
    ".kt",
    ".kts",
    ".swift",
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
    if ext in (".kt", ".kts"):
        return "kotlin"
    if ext == ".swift":
        return "swift"
    return "unknown"


def _compute_centrality(lines: list[str]) -> float:
    """Approximate hybrid centrality: branch density + call fan-in, normalized to 0..1."""
    branch_count = 0
    call_count = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue
        if any(
            kw in stripped
            for kw in ("if ", "else", "for ", "while ", "switch", "match ", "case ")
        ):
            branch_count += 1
        if re.search(r"\w+\s*\(", stripped):
            call_count += 1
    total = branch_count + call_count
    if total == 0:
        return 0.0
    score = (branch_count * 0.6 + call_count * 0.4) / total
    return min(1.0, max(0.0, score))


def _extract_function_name_c_like(lines: list[str], line_idx: int) -> str:
    """Walk backwards to find the enclosing function name for C-like languages."""
    func_re = re.compile(
        r"^\s*(?:static\s+|extern\s+|inline\s+|export\s+|pub\s+|fn\s+|func\s+|function\s+)?"
        r"(?:\w+\s+)*\w+\s*\("
    )
    for i in range(line_idx, -1, -1):
        line = lines[i].strip()
        if (
            not line
            or line.startswith("//")
            or line.startswith("/*")
            or line.startswith("*")
        ):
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
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
            node.lineno <= line_no <= (node.end_lineno or node.lineno)
        ):
            depth = 0
            for parent in ast.walk(tree):
                if (
                    isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and parent.lineno <= node.lineno
                    and (parent.end_lineno or parent.lineno)
                    >= (node.end_lineno or node.lineno)
                ):
                    depth += 1
            if depth > best_depth:
                best_depth = depth
                best_name = node.name
    return best_name


def _analyze_c_cpp(
    lines: list[str], file_path: Path, language: str
) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    memcpy_re = re.compile(
        r"\b(memcpy|memmove|strcpy|strncpy|sprintf|snprintf|read|recv)\s*\("
    )
    malloc_arith_re = re.compile(r"\b(malloc|calloc|realloc)\s*\([^)]*[\*\+]")
    cast_re = re.compile(r"\((?:size_t|unsigned|uint\d+_t)\)\s*\w+")
    neg_check_re = re.compile(r"\w+\s*<\s*0\b")
    magic_re = re.compile(r'\b(memcmp|strncmp)\s*\([^,]+,\s*"([^"]+)"')
    hex_magic_re = re.compile(r"==\s*0x[0-9a-fA-F]{4,}")
    printf_var_re = re.compile(r"\bprintf\s*\(\s*([a-zA-Z_]\w*)\s*\)")

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("//")
            or stripped.startswith("/*")
            or stripped.startswith("*")
        ):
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


def _analyze_python(
    tree: ast.AST, lines: list[str], file_path: Path, language: str
) -> list[RangeViolationHint]:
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
                    if isinstance(arg, ast.Constant) and isinstance(
                        arg.value, (str, bytes)
                    ):
                        value = arg.value
                        literal = (
                            value.decode("latin-1")
                            if isinstance(value, bytes)
                            else value
                        )
                        hints.append(
                            RangeViolationHint(
                                file=rel_file,
                                line=line_no,
                                function=func,
                                language=language,
                                hazard_kind="magic_branch_guard",
                                risk_score=7.8,
                                centrality_score=centrality,
                                expression=expr,
                                boundary_values=[literal],
                                rationale=f"Magic byte guard comparing against '{literal}'",
                            )
                        )
            if func_name in ("bytearray", "bytes") and node.args:
                arg = node.args[0]
                if not (
                    isinstance(arg, ast.Constant)
                    and isinstance(arg.value, (str, bytes))
                ):
                    hints.append(
                        RangeViolationHint(
                            file=rel_file,
                            line=line_no,
                            function=func,
                            language=language,
                            hazard_kind="unchecked_alloc",
                            risk_score=7.9,
                            centrality_score=centrality,
                            expression=expr,
                            boundary_values=["0", "1", "65535", "65536", "0x7fffffff"],
                            rationale="Allocation size derived from a dynamic value",
                        )
                    )

        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            hints.append(
                RangeViolationHint(
                    file=rel_file,
                    line=line_no,
                    function=func,
                    language=language,
                    hazard_kind="unsafe_slice",
                    risk_score=8.1,
                    centrality_score=centrality,
                    expression=expr,
                    boundary_values=["0", "-1", "1", "len-1", "len", "len+1"],
                    rationale="Slice bounds may exceed the source buffer",
                )
            )

        if isinstance(node, ast.Compare):
            for comparator in node.comparators:
                literal: str | None = None
                if isinstance(comparator, ast.Constant):
                    if isinstance(comparator.value, str) and len(comparator.value) >= 4:
                        literal = comparator.value
                    elif isinstance(comparator.value, int) and abs(
                        comparator.value
                    ) >= 0x10000:
                        literal = hex(comparator.value)
                if literal is not None:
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
                            boundary_values=[literal],
                            rationale=f"Branch compares against magic constant {literal}",
                        )
                    )
                    break

    return hints


RegexRule = tuple[
    re.Pattern[str],
    HazardKind,
    float,
    list[str],
    str,
]


def _analyze_rules(
    lines: list[str],
    file_path: Path,
    language: str,
    rules: list[RegexRule],
) -> list[RangeViolationHint]:
    hints: list[RangeViolationHint] = []
    centrality = _compute_centrality(lines)
    rel_file = str(file_path)

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("//")
            or stripped.startswith("/*")
            or stripped.startswith("*")
            or stripped.startswith("#")
        ):
            continue
        func = _extract_function_name_c_like(lines, idx)
        for pattern, kind, risk, boundaries, rationale in rules:
            if pattern.search(stripped):
                hints.append(
                    RangeViolationHint(
                        file=rel_file,
                        line=idx + 1,
                        function=func,
                        language=language,
                        hazard_kind=kind,
                        risk_score=risk,
                        centrality_score=centrality,
                        expression=stripped,
                        boundary_values=list(boundaries),
                        rationale=rationale,
                    )
                )
    return hints


def _analyze_go(
    lines: list[str], file_path: Path, language: str
) -> list[RangeViolationHint]:
    rules: list[RegexRule] = [
        (
            re.compile(r"\bcopy\s*\("),
            "buffer_bounds",
            8.7,
            ["0", "1", "len-1", "len", "len+1"],
            "Go slice copy depends on overlapping or undersized slice lengths",
        ),
        (
            re.compile(r"\bmake\s*\(\s*\[\]"),
            "unchecked_alloc",
            8.1,
            ["0", "1", "65536", "0x7fffffff", "0x100000000"],
            "Slice allocation size may be derived from untrusted input",
        ),
        (
            re.compile(r"\w+\s*\[[^\]]*:[^\]]*\]"),
            "unsafe_slice",
            8.5,
            ["0", "-1", "len-1", "len", "len+1"],
            "Slice bounds may exceed the backing buffer",
        ),
        (
            re.compile(
                r"\b(?:uint8|uint16|uint32|uint64|uintptr|int8|int16)\s*\("
            ),
            "signed_unsigned_cast",
            8.3,
            ["-1", "0", "127", "128", "255", "256", "0xffffffff"],
            "Narrowing or signed/unsigned integer conversion may wrap",
        ),
        (
            re.compile(r"\b(?:LittleEndian|BigEndian)\.[A-Za-z0-9]+\s*\("),
            "integer_overflow",
            7.9,
            ["0", "0x7fffffff", "0xffffffff", "0xffffffffffffffff"],
            "Fixed-width binary decoding should be checked at integer boundaries",
        ),
    ]
    hints = _analyze_rules(lines, file_path, language, rules)
    hex_magic_re = re.compile(r"==\s*(0x[0-9a-fA-F]{4,})")
    string_magic_re = re.compile(r'==\s*"([^"\n]{4,})"')
    centrality = _compute_centrality(lines)
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        for pattern in (hex_magic_re, string_magic_re):
            match = pattern.search(stripped)
            if match:
                literal = match.group(1)
                hints.append(
                    RangeViolationHint(
                        file=str(file_path),
                        line=idx + 1,
                        function=_extract_function_name_c_like(lines, idx),
                        language=language,
                        hazard_kind="magic_branch_guard",
                        risk_score=7.8,
                        centrality_score=centrality,
                        expression=stripped,
                        boundary_values=[literal],
                        rationale=f"Magic branch guard against {literal}",
                    )
                )
    return hints


def _analyze_rust(
    lines: list[str], file_path: Path, language: str
) -> list[RangeViolationHint]:
    rules: list[RegexRule] = [
        (
            re.compile(
                r"\b(?:get_unchecked|from_raw_parts|from_raw_parts_mut|"
                r"copy_nonoverlapping|set_len)\b"
            ),
            "buffer_bounds",
            9.2,
            ["0", "1", "len-1", "len", "len+1"],
            "Unchecked pointer or slice operation can violate Rust bounds invariants",
        ),
        (
            re.compile(r"\w+\s*\[[^\]]*:[^\]]*\]"),
            "unsafe_slice",
            8.7,
            ["0", "len-1", "len", "len+1"],
            "Rust slice indexing can panic when bounds exceed the buffer",
        ),
        (
            re.compile(r"\.unwrap\s*\(\s*\)"),
            "null_deref",
            7.7,
            ["0", "1", "null"],
            "Unwrap on attacker-controlled optional or result values can abort",
        ),
        (
            re.compile(r"\b(?:with_capacity|vec!\s*\[)[^\n]*"),
            "unchecked_alloc",
            8.0,
            ["0", "1", "65536", "0x7fffffff", "0xffffffff"],
            "Allocation capacity may be controlled by input size",
        ),
        (
            re.compile(r"\bas\s+(?:u8|u16|u32|u64|usize|i8|i16)\b"),
            "signed_unsigned_cast",
            8.5,
            ["-1", "0", "127", "128", "255", "256"],
            "Rust as-cast can truncate or wrap integer values",
        ),
        (
            re.compile(r"\bfrom_(?:le|be|ne)_bytes\b"),
            "integer_overflow",
            7.9,
            ["0", "0x7fffffff", "0xffffffff", "0xffffffffffffffff"],
            "Decoded fixed-width integer requires boundary testing",
        ),
    ]
    hints = _analyze_rules(lines, file_path, language, rules)
    hex_magic_re = re.compile(r"==\s*(0x[0-9a-fA-F]{4,})")
    centrality = _compute_centrality(lines)
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        match = hex_magic_re.search(stripped)
        if match:
            literal = match.group(1)
            hints.append(
                RangeViolationHint(
                    file=str(file_path),
                    line=idx + 1,
                    function=_extract_function_name_c_like(lines, idx),
                    language=language,
                    hazard_kind="magic_branch_guard",
                    risk_score=7.8,
                    centrality_score=centrality,
                    expression=stripped,
                    boundary_values=[literal],
                    rationale=f"Hex magic constant guard {literal}",
                )
            )
    return hints


def _analyze_js_ts(
    lines: list[str], file_path: Path, language: str
) -> list[RangeViolationHint]:
    rules: list[RegexRule] = [
        (
            re.compile(r"\bBuffer\.alloc(?:Unsafe)?\s*\("),
            "unchecked_alloc",
            8.4,
            ["0", "1", "65535", "65536", "0x7fffffff"],
            "Buffer allocation size may be attacker controlled",
        ),
        (
            re.compile(
                r"\b(?:readUInt|readInt|readFloat|readDouble)"
                r"(?:8|16|32|LE|BE|LE32|BE32|LE16|BE16)?\w*\s*\("
            ),
            "buffer_bounds",
            8.7,
            ["0", "1", "len-1", "len", "len+1", "0x7fffffff", "0xffffffff"],
            "Buffer read can exceed input length or produce boundary integers",
        ),
        (
            re.compile(r"\.(?:subarray|slice)\s*\("),
            "unsafe_slice",
            8.2,
            ["0", "-1", "1", "len-1", "len", "len+1"],
            "Buffer slice offsets may be negative or exceed the buffer",
        ),
        (
            re.compile(r"\b(?:new\s+DataView|\.setUint\w*|\.getUint\w*)\b"),
            "integer_overflow",
            7.9,
            ["0", "255", "256", "0x7fffffff", "0xffffffff"],
            "DataView access and conversion should be tested at type boundaries",
        ),
        (
            re.compile(r"\|\s*0\b"),
            "signed_unsigned_cast",
            8.1,
            ["-1", "0", "0x7fffffff", "0x80000000", "0xffffffff"],
            "JavaScript bitwise coercion converts values to signed 32-bit integers",
        ),
        (
            re.compile(r"(?:==|===)\s*0x[0-9a-fA-F]{4,}"),
            "magic_branch_guard",
            7.8,
            ["0x7fffffff", "0xffffffff"],
            "Branch compares against a hexadecimal magic constant",
        ),
    ]
    return _analyze_rules(lines, file_path, language, rules)


def _kotlin_swift_rules() -> list[RegexRule]:
    return [
        (
            re.compile(r"\bUnsafeMutablePointer\b"),
            "buffer_bounds",
            9.2,
            ["0", "1", "len-1", "len", "len+1"],
            "UnsafeMutablePointer access can bypass language bounds checks",
        ),
        (
            re.compile(r"\bUnsafeRawPointer\b"),
            "buffer_bounds",
            9.2,
            ["0", "1", "len-1", "len", "len+1"],
            "UnsafeRawPointer access can read or write outside the input allocation",
        ),
        (
            re.compile(r"\bunsafeBitCast\b"),
            "signed_unsigned_cast",
            8.8,
            ["-1", "0", "0x7fffffff", "0x80000000", "0xffffffff"],
            "unsafeBitCast reinterprets bits without a value range conversion",
        ),
        (
            re.compile(r"\bsubList\s*\("),
            "unsafe_slice",
            8.7,
            ["0", "-1", "1", "len-1", "len", "len+1"],
            "subList range endpoints may be inverted or outside the collection",
        ),
        (
            re.compile(r"\bcopyOfRange\s*\("),
            "unsafe_slice",
            8.7,
            ["0", "-1", "1", "len-1", "len", "len+1"],
            "copyOfRange endpoints may produce invalid or oversized ranges",
        ),
        (
            re.compile(r"\bslice\s*\("),
            "unsafe_slice",
            8.5,
            ["0", "-1", "1", "len-1", "len", "len+1"],
            "slice bounds may exceed the source collection or buffer",
        ),
        (
            re.compile(r"\badvanced\s*\(\s*by\s*:"),
            "buffer_bounds",
            8.6,
            ["0", "1", "-1", "len-1", "len", "len+1"],
            "Advancing an index or pointer by an unchecked offset can cross bounds",
        ),
        (
            re.compile(r"\btoInt\s*\(\s*\)"),
            "integer_overflow",
            8.3,
            ["-2147483649", "-2147483648", "2147483647", "2147483648", "0xffffffff"],
            "toInt() can truncate a wider or unsigned integer to 32 bits",
        ),
    ]


def _analyze_kotlin(
    lines: list[str], file_path: Path, language: str = "kotlin"
) -> list[RangeViolationHint]:
    return _analyze_rules(lines, file_path, language, _kotlin_swift_rules())


def _analyze_swift(
    lines: list[str], file_path: Path, language: str = "swift"
) -> list[RangeViolationHint]:
    return _analyze_rules(lines, file_path, language, _kotlin_swift_rules())


def analyze_file_range_hazards(
    file_path: str | Path, root_dir: str | Path
) -> list[RangeViolationHint]:
    """Analyze one supported source file and return its range-violation hints."""
    path = Path(file_path)
    if not path.exists():
        candidate = Path(root_dir) / path
        if candidate.exists():
            path = candidate
    if not path.is_file():
        return []

    ext = path.suffix.lower()
    detected = _detect_language(ext)
    if ext not in _SUPPORTED_EXTS or detected == "unknown":
        return []

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()

    if detected == "c_cpp":
        language = "c" if ext in (".c", ".h") else "cpp"
        return _analyze_c_cpp(lines, path, language)
    if detected == "python":
        try:
            tree = ast.parse(text, filename=str(path))
        except (SyntaxError, ValueError):
            return []
        return _analyze_python(tree, lines, path, "python")
    if detected == "go":
        return _analyze_go(lines, path, "go")
    if detected == "rust":
        return _analyze_rust(lines, path, "rust")
    if detected == "js_ts":
        return _analyze_js_ts(
            lines, path, "ts" if ext == ".ts" else "js"
        )
    if detected == "kotlin":
        return _analyze_kotlin(lines, path, "kotlin")
    if detected == "swift":
        return _analyze_swift(lines, path, "swift")
    return []


def _boundary_seed_candidates(value: str) -> list[bytes]:
    token = value.strip()
    if not token:
        return []

    candidates: list[bytes] = []
    number: int | None = None
    try:
        if token.lower().startswith(("0x", "-0x")):
            number = int(token, 16)
        elif re.fullmatch(r"[-+]?\d+", token):
            number = int(token, 10)
    except ValueError:
        number = None

    if number is not None:
        formats: list[str] = []
        if -(1 << 31) <= number < (1 << 31):
            formats.append("<i")
        if 0 <= number < (1 << 32):
            formats.append("<I")
        if -(1 << 63) <= number < (1 << 63):
            formats.append("<q")
        if 0 <= number < (1 << 64):
            formats.append("<Q")
        for fmt in formats:
            try:
                packed = struct.pack(fmt, number)
            except struct.error:
                continue
            if packed not in candidates:
                candidates.append(packed)
        return candidates

    if len(token) <= 128 and "\n" not in token and "\r" not in token:
        try:
            encoded = token.encode("utf-8")
        except UnicodeEncodeError:
            encoded = token.encode("latin-1", errors="ignore")
        if encoded:
            candidates.append(encoded)
    return candidates


def analyze_project_range_violations(
    root_dir: str | Path,
) -> TargetRangeProfile:
    """Analyze all supported source files below root_dir into a target profile."""
    root = Path(root_dir)
    files: list[Path] = []

    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                name for name in dirnames if name not in _SKIP_DIRS
            )
            for filename in sorted(filenames):
                path = Path(dirpath) / filename
                if path.suffix.lower() in _SUPPORTED_EXTS:
                    files.append(path)
    files.sort()

    hints: list[RangeViolationHint] = []
    for path in files:
        hints.extend(analyze_file_range_hazards(path, root))

    priority_seeds: list[bytes] = []
    seen_seeds: set[bytes] = set()
    tokens: set[str] = set()
    for hint in hints:
        for value in hint.boundary_values:
            token = value.strip()
            if token:
                tokens.add(token)
            for seed in _boundary_seed_candidates(value):
                if seed not in seen_seeds:
                    seen_seeds.add(seed)
                    priority_seeds.append(seed)
                    if len(priority_seeds) >= 128:
                        break
            if len(priority_seeds) >= 128:
                break
        if len(priority_seeds) >= 128:
            break

    return TargetRangeProfile(
        source_root=str(root),
        files_scanned=len(files),
        hints=hints,
        priority_seeds=priority_seeds,
        dictionary_tokens=sorted(tokens)[:256],
    )