"""Static fuzz harness quality grader (M270).

Evaluates fuzz harnesses across 8 quality dimensions without executing
any target code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

HarnessLanguage = Literal["python", "c", "cpp", "rust", "go", "javascript"]


@dataclass
class RubricCheck:
    """A single rubric evaluation result."""

    check_id: str
    title: str
    weight: int
    score: int
    passed: bool
    finding: str
    suggestion: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "check_id": self.check_id,
            "title": self.title,
            "weight": self.weight,
            "score": self.score,
            "passed": self.passed,
            "finding": self.finding,
            "suggestion": self.suggestion,
        }


@dataclass
class HarnessGradeReport:
    """Complete grading report for a fuzz harness."""

    language: HarnessLanguage
    filename: str
    total_score: int
    grade: Literal["A", "B", "C", "D", "F"]
    checks: list[RubricCheck] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "language": self.language,
            "filename": self.filename,
            "total_score": self.total_score,
            "grade": self.grade,
            "checks": [check.to_dict() for check in self.checks],
            "recommendations": self.recommendations,
        }

    def to_markdown(self) -> str:
        """Render the report as a Markdown document."""
        lines = ["# Fuzz Harness Quality Report", ""]
        lines.append(f"- **Language:** {self.language}")
        lines.append(f"- **Filename:** {self.filename}")
        lines.append(f"- **Total Score:** {self.total_score}/100")
        lines.append(f"- **Grade:** {self.grade}")
        lines.append("")
        lines.append("## Dimension Breakdown")
        lines.append("")
        lines.append("| Check | Weight | Score | Result |")
        lines.append("|-------|--------|-------|--------|")
        for check in self.checks:
            result = "PASS" if check.passed else "FAIL"
            lines.append(
                f"| {check.title} | {check.weight} | {check.score} | {result} |"
            )
        lines.append("")
        if self.recommendations:
            lines.append("## Recommendations")
            lines.append("")
            for rec in self.recommendations:
                lines.append(f"- {rec}")
            lines.append("")
        return "\n".join(lines)


def detect_harness_language(code: str, filename: str = "") -> HarnessLanguage:
    """Infer the harness language from filename suffix or code patterns."""
    lower_filename = filename.lower()
    if lower_filename.endswith(".rs"):
        return "rust"
    if lower_filename.endswith(".go"):
        return "go"
    if lower_filename.endswith(".js") or lower_filename.endswith(".ts") or lower_filename.endswith(".mjs"):
        return "javascript"
    if lower_filename.endswith(".cpp") or lower_filename.endswith(".cc") or lower_filename.endswith(".cxx") or lower_filename.endswith(".hpp"):
        return "cpp"
    if lower_filename.endswith(".c") or lower_filename.endswith(".h"):
        return "c"
    if lower_filename.endswith(".py"):
        return "python"

    if "fuzz_target!" in code or "libfuzzer_sys" in code or "#![no_main]" in code or "&[u8]" in code or "pub fn " in code or "#[cfg(" in code:
        return "rust"
    if "*testing.F" in code or ("package " in code and "func Fuzz" in code):
        return "go"
    if "LLVMFuzzerTestOneInput" in code:
        if "FuzzedDataProvider" in code or "std::" in code or 'extern "C"' in code:
            return "cpp"
        return "c"
    if "export function fuzz" in code or "module.exports" in code:
        return "javascript"

    return "python"


def _check_canonical_entrypoint(code: str) -> tuple[int, str, str | None]:
    """Check for canonical entry point detection."""
    patterns = [
        r"LLVMFuzzerTestOneInput",
        r"TestOneInput",
        r"atheris\.Setup",
        r"fuzz_target!",
        r"func Fuzz",
        r"export function fuzz",
        r"module\.exports\.fuzz",
    ]
    for pattern in patterns:
        if re.search(pattern, code):
            return 15, "Canonical entry point detected.", None
    return 0, (
        "No canonical entry point found. Ensure the harness exposes the "
        "expected entry point for your language."
    ), "Add the canonical fuzz entry point (e.g., LLVMFuzzerTestOneInput for C/C++)."


def _check_determinism_hygiene(code: str) -> tuple[int, str, str | None]:
    """Check for nondeterministic calls or network access."""
    nondeterministic_patterns = [
        r"time\.time",
        r"random\.",
        r"\brand\(",
        r"\bsrand\(",
        r"Math\.random",
        r"SystemTime::now",
        r"time\.Now\(",
        r"\bgetpid\(",
        r"uuid4",
    ]
    network_patterns = [
        r"urllib",
        r"requests\.",
        r"socket\.",
        r"\bcurl\b",
        r"fetch\(",
        r"http\.Get",
    ]
    for pattern in nondeterministic_patterns:
        if re.search(pattern, code):
            return 0, (
                f"Nondeterministic call detected: {pattern}. This can cause "
                "flaky or non-reproducible crashes."
            ), "Remove nondeterministic calls (time, random, getpid, uuid4)."
    for pattern in network_patterns:
        if re.search(pattern, code):
            return 0, (
                f"Live network call detected: {pattern}. Network access makes "
                "harnesses non-reproducible."
            ), "Remove network calls (urllib, requests, socket, curl, fetch)."
    return 15, "No nondeterministic or network calls detected.", None


def _check_input_size_bounds(code: str) -> tuple[int, str, str | None]:
    """Check for input size validation."""
    patterns = [
        r"len\(data\)",
        r"Size\s*<",
        r"size\s*<",
        r"data\.len\(",
        r"if len\(b\)",
    ]
    for pattern in patterns:
        if re.search(pattern, code):
            return 15, "Input size bounds detected.", None
    return 0, (
        "No input size bounds detected. Add minimum/maximum length checks "
        "to prevent trivial OOB or empty-input crashes."
    ), "Add input size validation (e.g., check len(data) against bounds)."


def _check_memory_and_alloc_safety(code: str) -> tuple[int, str, str | None]:
    """Check for unsafe memory allocation or command execution."""
    dangerous_patterns = [
        r"system\(",
        r"os\.system",
        r"eval\(",
        r"exec\(",
    ]
    for pattern in dangerous_patterns:
        if re.search(pattern, code):
            return 0, (
                f"Dangerous call detected: {pattern}. Executing commands or "
                "evaluating code from untrusted input is unsafe."
            ), "Avoid system(), os.system, eval(), or exec() on untrusted input."
    return 15, "No dangerous allocation or execution calls detected.", None


def _check_structured_input_slicing(code: str) -> tuple[int, str, str | None]:
    """Check for structured input parsing."""
    patterns = [
        r"FuzzedDataProvider",
        r"arbitrary::Unstructured",
        r"struct\.unpack",
        r"Unstructured",
    ]
    for pattern in patterns:
        if re.search(pattern, code):
            return 10, "Structured input slicing detected.", None
    return 0, (
        "No structured input parsing detected. Blindly passing raw bytes "
        "without structure limits coverage."
    ), "Use FuzzedDataProvider or structured parsing instead of raw bytes."


def _check_exception_or_error_hygiene(code: str) -> tuple[int, str, str | None]:
    """Check for proper error handling."""
    if "python" in code.lower() or "atheris" in code.lower():
        if "try:" in code or "except" in code:
            return 10, "Exception handling detected.", None
        return 0, (
            "No exception handling detected. Python harnesses should catch "
            "expected validation errors."
        ), "Wrap input processing in try/except to handle validation errors."
    if "rust" in code.lower():
        unwrap_count = code.count("unwrap()")
        if unwrap_count > 5:
            return 0, (
                f"Excessive unwrap() usage ({unwrap_count}). This can panic "
                "on unexpected input."
            ), "Replace unwrap() with proper error handling (match or ?)."
        return 10, "Reasonable error handling detected.", None
    return 10, "Error handling appears adequate.", None


def _check_resource_cleanup(code: str) -> tuple[int, str, str | None]:
    """Check for balanced resource cleanup."""
    patterns = [
        r"free\(",
        r"close\(",
        r"finally:",
        r"defer",
        r"with ",
    ]
    for pattern in patterns:
        if re.search(pattern, code):
            return 10, "Resource cleanup detected.", None
    return 0, (
        "No resource cleanup detected. Ensure resources are properly freed "
        "to avoid leaks."
    ), "Add resource cleanup (free, close, finally, defer, or with statements)."


def _check_portability_and_no_hardcoded_paths(code: str) -> tuple[int, str, str | None]:
    """Check for hardcoded paths or credentials."""
    patterns = [
        r"/home/",
        r"C:\\",
        r"/Users/",
        r"api_key",
        r"api-key",
        r"token",
        r"secret",
    ]
    for pattern in patterns:
        if re.search(pattern, code, re.IGNORECASE):
            return 0, (
                f"Potential hardcoded path or credential detected: {pattern}. "
                "This reduces portability and may leak secrets."
            ), "Remove hardcoded paths and credentials; use environment variables."
    return 10, "No hardcoded paths or credentials detected.", None


def grade_harness(
    code: str,
    *,
    language: HarnessLanguage | None = None,
    filename: str = "harness",
) -> HarnessGradeReport:
    """Grade a fuzz harness across 8 quality dimensions."""
    if language is None:
        language = detect_harness_language(code, filename)

    checks = [
        RubricCheck(
            check_id="canonical_entrypoint",
            title="Canonical Entrypoint",
            weight=15,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="determinism_hygiene",
            title="Determinism Hygiene",
            weight=15,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="input_size_bounds",
            title="Input Size Bounds",
            weight=15,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="memory_and_alloc_safety",
            title="Memory & Alloc Safety",
            weight=15,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="structured_input_slicing",
            title="Structured Input Slicing",
            weight=10,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="exception_or_error_hygiene",
            title="Exception/Error Hygiene",
            weight=10,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="resource_cleanup",
            title="Resource Cleanup",
            weight=10,
            score=0,
            passed=False,
            finding="",
        ),
        RubricCheck(
            check_id="portability_and_no_hardcoded_paths",
            title="Portability & No Hardcoded Paths",
            weight=10,
            score=0,
            passed=False,
            finding="",
        ),
    ]

    evaluations = [
        _check_canonical_entrypoint,
        _check_determinism_hygiene,
        _check_input_size_bounds,
        _check_memory_and_alloc_safety,
        _check_structured_input_slicing,
        _check_exception_or_error_hygiene,
        _check_resource_cleanup,
        _check_portability_and_no_hardcoded_paths,
    ]

    recommendations: list[str] = []

    for check, evaluate in zip(checks, evaluations, strict=True):
        score, finding, suggestion = evaluate(code)
        check.score = score
        check.passed = score > 0
        check.finding = finding
        check.suggestion = suggestion
        if not check.passed and suggestion:
            recommendations.append(suggestion)

    total_score = sum(check.score for check in checks)

    if total_score >= 90:
        grade: Literal["A", "B", "C", "D", "F"] = "A"
    elif total_score >= 80:
        grade = "B"
    elif total_score >= 70:
        grade = "C"
    elif total_score >= 60:
        grade = "D"
    else:
        grade = "F"

    return HarnessGradeReport(
        language=language,
        filename=filename,
        total_score=total_score,
        grade=grade,
        checks=checks,
        recommendations=recommendations,
    )


def grade_harness_file(path: Path) -> HarnessGradeReport:
    """Read a harness file and grade it."""
    code = path.read_text(encoding="utf-8")
    return grade_harness(code, filename=path.name)
