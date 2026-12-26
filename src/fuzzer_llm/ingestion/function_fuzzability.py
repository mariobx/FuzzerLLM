"""Multi-language offline function fuzzability & harness-effort estimator.

Grounded in FuzzGen / OSS-Fuzz-Gen heuristics for identifying functions
that are good candidates for automated fuzz harness generation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 262_144
MAX_FILES = 400

# Directories to skip during traversal
_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "target",
        "node_modules",
        ".git",
        ".venv",
        "dist",
        "build",
        "__pycache__",
        "tests",
        "test",
    }
)

# Mapping of file extensions to language identifiers
_EXT_TO_LANG: dict[str, str] = {
    ".rs": "rust",
    ".py": "python",
    ".c": "c_cpp",
    ".h": "c_cpp",
    ".cc": "c_cpp",
    ".cpp": "c_cpp",
    ".go": "go",
    ".ts": "js_ts",
    ".js": "js_ts",
}

# ---------------------------------------------------------------------------
# Pre-compiled regexes (strictly linear time, no nested quantifiers)
# ---------------------------------------------------------------------------

# Rust: pub fn name(params) or fn name(params)
_RE_RUST_FN = re.compile(
    r"^(?:pub\s+)?fn\s+(\w+)\s*\(([^)]*)\)"
)

# Python: def name(params)
_RE_PYTHON_FN = re.compile(
    r"^def\s+(\w+)\s*\(([^)]*)\)"
)

# Go: func name(params) or func (recv) name(params)
_RE_GO_FN = re.compile(
    r"^func\s+(?:\([^)]+\)\s*)?(\w+)\s*\(([^)]*)\)"
)

# C/C++: type name(params) — broad match, filtered later
_RE_C_CPP_FN = re.compile(
    r"^[a-zA-Z_][\w\s\*&:<>,]*?\b(\w+)\s*\(([^)]*)\)\s*\{?"
)

# JS/TS: export function name(params) or function name(params)
_RE_JS_TS_FN = re.compile(
    r"^(?:export\s+)?function\s+(\w+)\s*\(([^)]*)\)"
)

# ---------------------------------------------------------------------------
# Scoring keyword sets
# ---------------------------------------------------------------------------

_HIGH_POS_NAME_KEYWORDS: frozenset[str] = frozenset(
    {
        "parser", "decode", "deserialize", "parse", "lexer", "eval",
        "validate", "route", "header", "frame", "packet", "json",
        "yaml", "toml", "xml", "sql", "regex", "utf8", "hex", "url",
        "uri", "path", "tar", "zip",
    }
)

_BYTE_SLICE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"&\[u8\]"),
    re.compile(r"&str"),
    re.compile(r"bytes"),
    re.compile(r"str\b"),
    re.compile(r"uint8_t"),
    re.compile(r"char\s*\*"),
    re.compile(r"\[\]byte"),
    re.compile(r"string"),
    re.compile(r"Buffer"),
)

_NEGATIVE_KEYWORDS: frozenset[str] = frozenset(
    {
        "network", "socket", "db", "filesystem", "async", "mutex",
        "env", "process", "thread", "spawn",
    }
)

_TEST_HELPER_PREFIXES: tuple[str, ...] = ("test_", "mock_", "bench_")

# C/C++ control keywords that look like functions but aren't
_C_CPP_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "while", "for", "switch", "return", "do", "else"}
)


@dataclass(frozen=True)
class FunctionFuzzability:
    """Result of fuzzability analysis for a single function."""

    file_path: str
    function_name: str
    language: str
    line_number: int
    fuzzability_score: float
    harness_effort: str  # "low" | "medium" | "high"
    signature_hint: str
    signals: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Convert to a plain dictionary suitable for JSON serialization."""
        return {
            "file_path": self.file_path,
            "function_name": self.function_name,
            "language": self.language,
            "line_number": self.line_number,
            "fuzzability_score": self.fuzzability_score,
            "harness_effort": self.harness_effort,
            "signature_hint": self.signature_hint,
            "signals": list(self.signals),
        }


def _is_public_or_exported(language: str, line: str) -> bool:
    """Check if the function declaration indicates public/exported visibility."""
    stripped = line.lstrip()
    if language == "rust":
        return stripped.startswith("pub ") or stripped.startswith("pub(crate) ")
    if language == "python":
        # Top-level functions (no leading whitespace after stripping) are public
        return not line.startswith((" ", "\t"))
    if language == "go":
        # Exported if first letter of function name is uppercase
        return True  # Determined per-function via name check below
    if language in ("js_ts",):
        return "export" in stripped
    if language == "c_cpp":
        # Assume C/C++ functions declared at top level are public
        return not line.startswith((" ", "\t"))
    return False


def _is_go_exported(func_name: str) -> bool:
    """Go exported functions start with an uppercase letter."""
    if func_name:
        return func_name[0].isupper()
    return False


def _count_params(params_str: str) -> int:
    """Count parameters from a parameter string (handles empty)."""
    stripped = params_str.strip()
    if not stripped:
        return 0
    # Split by comma, but be careful with nested generics/parens
    depth = 0
    count = 1
    for ch in stripped:
        if ch in ("(", "[", "{", "<"):
            depth += 1
        elif ch in (")", "]", "}", ">"):
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


def _extract_functions(
    content: str, language: str, file_path_str: str
) -> list[tuple[str, int, str]]:
    """Extract function signatures from source content.

    Returns list of (function_name, line_number_0based, params_str).
    """
    results: list[tuple[str, int, str]] = []

    if language == "rust":
        pattern = _RE_RUST_FN
    elif language == "python":
        pattern = _RE_PYTHON_FN
    elif language == "go":
        pattern = _RE_GO_FN
    elif language == "c_cpp":
        pattern = _RE_C_CPP_FN
    elif language == "js_ts":
        pattern = _RE_JS_TS_FN
    else:
        return results

    for line_idx, line in enumerate(content.splitlines()):
        m = pattern.match(line)
        if m is None:
            continue
        func_name = m.group(1)
        params_str = m.group(2).strip()

        # For C/C++, skip common control keywords and declarations
        if language == "c_cpp" and func_name in _C_CPP_CONTROL_KEYWORDS:
            continue

        results.append((func_name, line_idx, params_str))

    return results


def _score_function(
    func_name: str,
    params_str: str,
    language: str,
    full_line: str,
) -> tuple[float, list[str]]:
    """Score a single function for fuzzability.

    Returns (score clamped to 0..100 rounded to 2 decimals, signals list).
    """
    score = 0.0
    signals: list[str] = []

    # --- High positive signals ---

    # Parser/decode/etc keywords in function name (+25)
    name_lower = func_name.lower()
    for kw in _HIGH_POS_NAME_KEYWORDS:
        if kw in name_lower:
            score += 25.0
            signals.append(f"keyword:{kw}")
            break  # Only count once

    # Byte-slice/string/buffer parameter types (+30)
    for pat in _BYTE_SLICE_PATTERNS:
        if pat.search(params_str):
            score += 30.0
            signals.append("byte_slice_param")
            break  # Only count once

    # Public/exported visibility (+15)
    is_public = False
    if language == "go":
        is_public = _is_go_exported(func_name)
    else:
        is_public = _is_public_or_exported(language, full_line)

    if is_public:
        score += 15.0
        signals.append("public_visibility")

    # Concise parameter list 1..3 args (+15)
    param_count = _count_params(params_str)
    if 1 <= param_count <= 3:
        score += 15.0
        signals.append(f"concise_params:{param_count}")

    # --- Negative signals (effort penalties) ---

    # Network/socket/db/etc in signature or name (-20)
    combined_lower = f"{name_lower} {params_str.lower()}"
    for kw in _NEGATIVE_KEYWORDS:
        if kw in combined_lower:
            score -= 20.0
            signals.append(f"negative:{kw}")
            break  # Only count once

    # Zero parameters (-25)
    if param_count == 0:
        score -= 25.0
        signals.append("zero_params")

    # More than 6 parameters (-15)
    if param_count > 6:
        score -= 15.0
        signals.append(f"many_params:{param_count}")

    # Test helper names (-40)
    for prefix in _TEST_HELPER_PREFIXES:
        if name_lower.startswith(prefix):
            score -= 40.0
            signals.append(f"test_helper:{prefix}")
            break

    # Clamp to 0..100
    clamped = max(0.0, min(100.0, score))
    return round(clamped, 2), signals


def _determine_effort(score: float) -> str:
    """Determine harness effort level from score."""
    if score >= 70.0:
        return "low"
    if score >= 45.0:
        return "medium"
    return "high"


def _should_skip_dir(name: str) -> bool:
    """Check if a directory name should be skipped."""
    return name in _SKIP_DIRS


def rank_directory_fuzzability(
    root_dir: Path,
    *,
    top_k: int = 20,
    max_files: int = MAX_FILES,
) -> dict[str, Any]:
    """Analyze a directory tree for fuzzable functions.

    Scans source files, extracts function signatures, scores each for
    fuzzability, and returns the top-k candidates sorted by score.

    Args:
        root_dir: Root directory to scan.
        top_k: Number of top candidates to return.
        max_files: Maximum number of files to scan.

    Returns:
        Dictionary with analysis results including top candidates.
    """
    all_findings: list[FunctionFuzzability] = []
    files_scanned = 0
    root_resolved = root_dir.resolve()

    # Walk the directory tree
    for dirpath, dirnames, filenames in root_dir.walk():
        # Filter out skipped directories (in-place modification)
        dirnames[:] = [d for d in dirnames if not _should_skip_dir(d)]

        for filename in sorted(filenames):
            if files_scanned >= max_files:
                break

            file_path = dirpath / filename
            ext = file_path.suffix.lower()
            language = _EXT_TO_LANG.get(ext)
            if language is None:
                continue

            # Skip symlinks that escape root
            if file_path.is_symlink():
                try:
                    resolved = file_path.resolve()
                    if not str(resolved).startswith(str(root_resolved)):
                        continue
                except OSError:
                    continue

            files_scanned += 1
            if files_scanned > max_files:
                break

            # Read file content with bounded read
            try:
                with file_path.open("rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES)
            except OSError:
                continue

            try:
                content = raw.decode("utf-8", errors="replace")
            except Exception:
                continue

            # Extract functions
            functions = _extract_functions(content, language, str(file_path))
            lines = content.splitlines()

            for func_name, line_idx, params_str in functions:
                full_line = lines[line_idx] if line_idx < len(lines) else ""

                score, sig_list = _score_function(
                    func_name, params_str, language, full_line
                )
                effort = _determine_effort(score)

                # Build signature hint (truncate long signatures)
                sig_hint = f"{func_name}({params_str})"
                if len(sig_hint) > 120:
                    sig_hint = sig_hint[:117] + "..."

                finding = FunctionFuzzability(
                    file_path=str(file_path),
                    function_name=func_name,
                    language=language,
                    line_number=line_idx + 1,  # 1-based for display
                    fuzzability_score=score,
                    harness_effort=effort,
                    signature_hint=sig_hint,
                    signals=tuple(sig_list),
                )
                all_findings.append(finding)

    # Sort: descending by score, ascending file_path, ascending function_name
    all_findings.sort(
        key=lambda f: (-f.fuzzability_score, f.file_path, f.function_name)
    )

    # Clamp top_k
    clamped_k = max(1, min(top_k, len(all_findings))) if all_findings else 0
    top = all_findings[:clamped_k]

    return {
        "root_dir": str(root_dir),
        "files_scanned": files_scanned,
        "functions_analyzed": len(all_findings),
        "top_k": clamped_k,
        "candidates": [f.to_dict() for f in top],
    }