from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final, Literal

__all__ = [
    "RootCauseCategory",
    "RootCauseDiagnosis",
    "extract_crash_location",
    "analyze_crash_root_cause",
]

RootCauseCategory = Literal[
    "buffer_overflow",
    "out_of_bounds_read",
    "use_after_free",
    "integer_overflow",
    "null_pointer_deref",
    "divide_by_zero",
    "format_string",
    "unhandled_exception",
    "rust_panic_oob",
    "timeout_or_dos",
    "unknown",
]


@dataclass(frozen=True)
class RootCauseDiagnosis:
    category: RootCauseCategory
    confidence: float
    crash_file: str | None
    crash_line: int | None
    crash_function: str | None
    offending_statement: str
    explanation: str
    suggested_guard: str
    unified_diff_hint: str
    cwe_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "confidence": self.confidence,
            "crash_file": self.crash_file,
            "crash_line": self.crash_line,
            "crash_function": self.crash_function,
            "offending_statement": self.offending_statement,
            "explanation": self.explanation,
            "suggested_guard": self.suggested_guard,
            "unified_diff_hint": self.unified_diff_hint,
            "cwe_id": self.cwe_id,
        }

    def to_markdown(self) -> str:
        return (
            f"### Root Cause Analysis: {self.category}\n"
            f"- **Confidence**: {self.confidence:.2f}\n"
            f"- **CWE**: {self.cwe_id}\n"
            f"- **Location**: `{self.crash_file}:{self.crash_line}` ({self.crash_function})\n"
            f"- **Offending Line**: `{self.offending_statement.strip()}`\n\n"
            f"**Explanation**:\n{self.explanation}\n\n"
            f"**Suggested Guard**:\n```\n{self.suggested_guard}\n```\n\n"
            f"**Patch Hint**:\n```diff\n{self.unified_diff_hint}\n```"
        )


# Regex patterns designed to be non-backtracking/linear to prevent ReDoS.
# We use non-greedy matches and avoid nested quantifiers.
# Truncation to 2048 chars is applied before matching.
RE_ASAN_FRAME: Final = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)\s+([^\s:]+):(\d+)(?::\d+)?")
RE_UBSAN_ERR: Final = re.compile(r"([^\s:]+):(\d+):\d+:\s+runtime error:")
RE_PYTHON_TRACE: Final = re.compile(r'File "([^"]+)",\s+line\s+(\d+),\s+in\s+([^\n]+)')
RE_RUST_PANIC: Final = re.compile(r"([^\s:'\"]+\.rs):(\d+):(\d+)")
RE_GO_PANIC: Final = re.compile(r"([^\s:]+\.go):(\d+)")


def extract_crash_location(stderr_text: str) -> tuple[str | None, int | None, str | None]:
    """Parses stderr to find file, line, and function."""
    if not stderr_text:
        return None, None, None

    lines = stderr_text.splitlines()
    for line in lines:
        # Strict bound to prevent ReDoS on massive lines
        safe_line = line[:2048]

        # ASan: #0 0x... in func file.c:42:5
        asan_match = RE_ASAN_FRAME.search(safe_line)
        if asan_match:
            return asan_match.group(2), int(asan_match.group(3)), asan_match.group(1)

        # UBSan: file.c:42:10: runtime error:
        ubsan_match = RE_UBSAN_ERR.search(safe_line)
        if ubsan_match:
            return ubsan_match.group(1), int(ubsan_match.group(2)), None

        # Python: File "foo.py", line 42, in bar
        py_match = RE_PYTHON_TRACE.search(safe_line)
        if py_match:
            return py_match.group(1), int(py_match.group(2)), py_match.group(3)

        # Rust: panicked at src/lib.rs:42:9
        rust_match = RE_RUST_PANIC.search(safe_line)
        if rust_match:
            return rust_match.group(1), int(rust_match.group(2)), None

        # Go: file.go:42
        go_match = RE_GO_PANIC.search(safe_line)
        if go_match:
            return go_match.group(1), int(go_match.group(2)), None

    return None, None, None


def analyze_crash_root_cause(
    stderr_text: str, *, source_code: str = "", language: str = "c", error_kind: str = ""
) -> RootCauseDiagnosis:
    """Analyzes stderr and source to diagnose the root cause and generate a patch hint."""
    file_path, line_idx, func_name = extract_crash_location(stderr_text)

    # Default values
    category: RootCauseCategory = "unknown"
    confidence = 0.5
    cwe = "CWE-703"
    explanation = "Could not determine the exact cause from the provided trace."
    suggested_guard = ""
    offending_stmt = "Unknown"

    # Extract offending statement from source if possible
    if source_code and line_idx is not None:
        src_lines = source_code.splitlines()
        if 1 <= line_idx <= len(src_lines):
            offending_stmt = src_lines[line_idx - 1]
        else:
            offending_stmt = "Source line out of bounds"

    # Logic for diagnosis
    combined_lower = f"{error_kind}\n{stderr_text}".lower()

    # 1. Buffer Overflows
    if any(x in combined_lower for x in ["buffer-overflow", "stack-buffer-overflow", "heap-buffer-overflow"]):
        if any(x in combined_lower for x in ["write", "memcpy", "strcpy", "sprintf"]):
            category = "buffer_overflow"
            cwe = "CWE-787"
            explanation = "Memory corruption detected via out-of-bounds write."
            suggested_guard = "if (index < max_size) { ... }"
        else:
            category = "out_of_bounds_read"
            cwe = "CWE-125"
            explanation = "Memory corruption detected via out-of-bounds read."
            suggested_guard = "if (index < max_size) { ... }"
        confidence = 0.9

    # 2. Use After Free
    elif any(x in combined_lower for x in ["use-after-free", "double-free"]):
        category = "use_after_free"
        cwe = "CWE-416"
        explanation = "Attempted to access memory that has already been deallocated."
        suggested_guard = "ptr = NULL; // after free"
        confidence = 0.9

    # 3. Integer Overflow
    elif any(x in combined_lower for x in ["integer-overflow", "signed integer overflow", "unsigned-integer-overflow"]):
        category = "integer_overflow"
        cwe = "CWE-190"
        explanation = "Arithmetic operation resulted in an integer overflow."
        suggested_guard = "if (__builtin_add_overflow(a, b, &res)) { ... }"
        confidence = 0.85

    # 4. Null Pointer
    elif any(x in combined_lower for x in ["null pointer", "segv on unknown address 0x0000", "nullpointerexception"]):
        category = "null_pointer_deref"
        cwe = "CWE-476"
        explanation = "Dereferenced a null or near-null pointer."
        suggested_guard = "if (ptr != NULL) { ... }"
        confidence = 0.9

    # 5. Divide by Zero
    elif any(x in combined_lower for x in ["division by zero", "zerodivisionerror", "fpe"]):
        category = "divide_by_zero"
        cwe = "CWE-369"
        explanation = "Arithmetic operation attempted division by zero."
        suggested_guard = "if (divisor != 0) { ... }"
        confidence = 0.9

    # 6. Rust Panic
    elif "panicked at" in combined_lower or "index out of bounds" in combined_lower:
        category = "rust_panic_oob"
        cwe = "CWE-129"
        explanation = "Rust runtime panic due to out-of-bounds access."
        suggested_guard = ".get(index).ok_or(...)"
        confidence = 0.8

    # 7. Python Exception
    elif "traceback" in combined_lower or any(x in combined_lower for x in ["valueerror", "indexerror", "keyerror"]):
        category = "unhandled_exception"
        cwe = "CWE-755"
        explanation = "Python runtime exception occurred."
        suggested_guard = "try: ... except Exception: ..."
        confidence = 0.7

    # 8. DoS / OOM
    elif any(x in combined_lower for x in ["timeout", "out-of-memory", "oom", "stack-overflow"]):
        category = "timeout_or_dos"
        cwe = "CWE-400"
        explanation = "Resource exhaustion or timeout detected."
        suggested_guard = "limit_resources(...)"
        confidence = 0.7

    # Generate Unified Diff Hint
    diff_hint = ""
    if file_path and line_idx is not None and source_code:
        src_lines = source_code.splitlines()
        if 1 <= line_idx <= len(src_lines):
            if suggested_guard:
                actual_diff = [
                    f"--- a/{file_path}",
                    f"+++ b/{file_path}",
                    f"@@ -{line_idx},{1} +{line_idx},{2} @@",
                    f"+{suggested_guard}",
                    f" {src_lines[line_idx-1]}",
                ]
                diff_hint = "\n".join(actual_diff)
            else:
                actual_diff = [
                    f"--- a/{file_path}",
                    f"+++ b/{file_path}",
                    f"@@ -{line_idx},{1} +{line_idx},{1} @@",
                    f" {src_lines[line_idx-1]}",
                ]
                diff_hint = "\n".join(actual_diff)

    return RootCauseDiagnosis(
        category=category,
        confidence=confidence,
        crash_file=file_path,
        crash_line=line_idx,
        crash_function=func_name,
        offending_statement=offending_stmt,
        explanation=explanation,
        suggested_guard=suggested_guard,
        unified_diff_hint=diff_hint,
        cwe_id=cwe,
    )
