"""Wave J M562: OSS-Fuzz-Gen and FuzzEval 6-Dimension Static Harness Quality Grader v2."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

_MAX_INPUT = 200_000

_ENTRY_RE = re.compile(
    r"LLVMFuzzerTestOneInput|TestOneInput|fuzz_target!|fn\s+Fuzz\b|fuzzerTestOneInput",
)
_NONDETERMINISM_PATTERNS = [
    "time.sleep", "sleep(", "usleep", "rand(", "random.",
    "time.time", "SystemTime::now", "Math.random",
    "socket", "http", "requests.",
]
_CLEANUP_RE = re.compile(
    r"free\(|delete\b|close\(|finally\s*:|drop\(|defer\b|\{[^{}]{0,2048}\}",
)
_MUTABLE_GLOBAL_RE = re.compile(r"static\s+mut\b|^global\s+", re.MULTILINE)
_SIZE_GUARD_RE = re.compile(
    r"size\s*<|size\s*>|len\(data\)|MAX_\w+|if\s+size\s*==\s*0|\.\.[=.]|clamp",
)


@dataclass
class DimensionScore:
    """Score for a single quality dimension."""

    name: str
    score: int
    max_score: int
    findings: list[str] = field(default_factory=list)
    repair_hint: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "score": self.score,
            "max_score": self.max_score,
            "findings": list(self.findings),
            "repair_hint": self.repair_hint,
        }


@dataclass
class HarnessGradeV2:
    """Aggregated grade across all six dimensions."""

    language: str
    total_score: int
    letter_grade: str
    dimensions: list[DimensionScore] = field(default_factory=list)
    repair_hints: list[str] = field(default_factory=list)
    passed: bool = False

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "total_score": self.total_score,
            "letter_grade": self.letter_grade,
            "grade": self.letter_grade,
            "dimensions": [d.to_dict() for d in self.dimensions],
            "repair_hints": list(self.repair_hints),
            "passed": self.passed,
        }

    def to_markdown(self) -> str:
        lines = [f"# Harness Grade V2 ({self.language})", ""]
        lines.append(f"**Total Score:** {self.total_score}/100  ")
        lines.append(f"**Letter Grade:** {self.letter_grade}  ")
        lines.append(f"**Passed:** {'Yes' if self.passed else 'No'}")
        lines.append("")
        for dim in self.dimensions:
            lines.append(
                f"## {dim.name}: {dim.score}/{dim.max_score}"
            )
            for finding in dim.findings:
                lines.append(f"- {finding}")
            if dim.repair_hint:
                lines.append(f"> **Hint:** {dim.repair_hint}")
            lines.append("")
        if self.repair_hints:
            lines.append("## Repair Hints")
            for hint in self.repair_hints:
                lines.append(f"- {hint}")
        return "\n".join(lines)


def _letter(total: int) -> str:
    if total >= 85:
        return "A"
    if total >= 70:
        return "B"
    if total >= 55:
        return "C"
    if total >= 40:
        return "D"
    return "F"


def _score_api_call_depth(
    source: str, target_symbols: list[str] | None,
) -> DimensionScore:
    findings: list[str] = []
    score = 0
    has_entry = bool(_ENTRY_RE.search(source))
    if has_entry:
        score += 10
    else:
        findings.append("No recognized fuzz entrypoint found")

    symbols = target_symbols or []
    matched = sum(1 for s in symbols if s and s in source)
    if symbols:
        ratio = matched / len(symbols) if symbols else 0
        score += min(10, int(ratio * 10))
        if matched == 0:
            findings.append("No target symbol invocations detected")
    else:
        # heuristic: look for function calls with data/size params
        call_re = re.compile(r"\b\w{1,64}\s*\(\s*(?:data|buf|input)")
        if call_re.search(source):
            score += 10
        elif len(source) > 200:
            score += 5
            findings.append("No clear API invocations with fuzz data")
        else:
            findings.append("Source too short to contain meaningful API calls")

    # Penalize trivial stubs (entrypoint exists but body is empty/trivial)
    if has_entry and len(source.strip()) < 80:
        score = max(0, score - 5)
        findings.append("Harness appears to be a trivial stub")

    return DimensionScore(
        name="api_call_depth",
        score=min(score, 20),
        max_score=20,
        findings=findings,
        repair_hint=(
            "Ensure the harness calls real target APIs with fuzz data."
            if score < 15 else ""
        ),
    )


def _score_input_consumption(source: str) -> DimensionScore:
    findings: list[str] = []
    score = 0

    data_used = bool(re.search(r"\bdata\b|\bbuf\b|\binput\b", source))
    size_used = bool(re.search(r"\bsize\b|\blen\b|\.size\(\)", source))
    fdp = "FuzzedDataProvider" in source

    if fdp or data_used and size_used:
        score += 10
    elif data_used or size_used:
        score += 5
        findings.append("Only partial input consumption detected")
    else:
        findings.append("No evidence of consuming fuzz input data/size")

    # Check for hardcoded constant inputs instead of using fuzz data
    if re.search(r"=\s*\[\s*0x[0-9a-fA-F]", source) and not fdp:
        score = max(0, score - 3)
        findings.append("Possible hardcoded input array detected")

    return DimensionScore(
        name="input_consumption",
        score=min(score, 20),
        max_score=20,
        findings=findings,
        repair_hint=(
            "Pass fuzz data and size into target API calls."
            if score < 15 else ""
        ),
    )


def _score_determinism(source: str) -> DimensionScore:
    findings: list[str] = []
    deductions = 0

    for pattern in _NONDETERMINISM_PATTERNS:
        if pattern in source:
            deductions += 5
            findings.append(f"Nondeterminism hazard: '{pattern}'")

    score = max(0, 20 - deductions)
    return DimensionScore(
        name="determinism",
        score=score,
        max_score=20,
        findings=findings,
        repair_hint=(
            "Remove nondeterministic calls (time, rand, network)."
            if score < 15 else ""
        ),
    )


def _score_state_reset_hygiene(source: str) -> DimensionScore:
    findings: list[str] = []
    score = 0

    has_cleanup = bool(_CLEANUP_RE.search(source))
    if has_cleanup:
        score += 10
    else:
        findings.append("No cleanup/teardown pattern detected")

    mutable_globals = _MUTABLE_GLOBAL_RE.findall(source)
    if mutable_globals:
        penalty = min(10, len(mutable_globals) * 3)
        score = max(0, score - penalty)
        findings.append(
            f"Unguarded mutable globals detected ({len(mutable_globals)})"
        )
    else:
        score += 5

    # Rust RAII / safe slice borrowing: a bounded `fuzz_target!` harness
    # using scoped `let bindings` and no `static mut`/`unsafe` globals
    # inherits clean scoped-state hygiene.
    is_rust = "fuzz_target!" in source
    has_unsafe = bool(re.search(r"\bunsafe\b", source))
    if is_rust and not mutable_globals and not has_unsafe and not has_cleanup:
        score += 5

    return DimensionScore(
        name="state_reset_hygiene",
        score=min(score, 15),
        max_score=15,
        findings=findings,
        repair_hint=(
            "Add proper cleanup and avoid mutable global state."
            if score < 10 else ""
        ),
    )


def _score_oom_timeout_guard(source: str) -> DimensionScore:
    findings: list[str] = []
    score = 0

    has_guard = bool(_SIZE_GUARD_RE.search(source))
    if has_guard:
        score += 10
    else:
        findings.append("No size/length guard detected")

    # Check for allocation with fuzz-controlled length
    alloc_re = re.compile(
        r"malloc\(|calloc\(|alloc\(|Vec::with_capacity|make_shared|new\s+\w+\[",
    )
    if alloc_re.search(source) and not has_guard:
        score = max(0, score - 5)
        findings.append("Unguarded allocation with potentially large size")
    elif alloc_re.search(source):
        score += 5

    return DimensionScore(
        name="oom_timeout_guard",
        score=min(score, 15),
        max_score=15,
        findings=findings,
        repair_hint=(
            "Add bounds checks on fuzz-controlled sizes before allocation."
            if score < 10 else ""
        ),
    )


def _score_sanitizer_readiness(source: str) -> DimensionScore:
    findings: list[str] = []
    score = 10

    # Python AST check
    is_python = bool(re.search(r"\bdef\s+\w+|import\s+\w+", source))
    if is_python:
        try:
            ast.parse(source)
        except SyntaxError as exc:
            score -= 5
            findings.append(f"Python syntax error: {exc.msg}")

    # Balanced braces check for C/C++/Rust/Go/JS/TS/Kotlin/Swift
    open_count = source.count("{") + source.count("(")
    close_count = source.count("}") + source.count(")")
    if abs(open_count - close_count) > 2:
        score -= 3
        findings.append("Unbalanced braces/parentheses detected")

    # Blanket exception swallowing
    if re.search(r"except\s+BaseException\s*:", source):
        score -= 4
        findings.append("Blanket BaseException catch hides crashes")
    elif re.search(r"except\s*:\s*(?:pass|\.\.\.)\s*$", source, re.MULTILINE):
        score -= 3
        findings.append("Empty except clause may hide sanitizer crashes")

    return DimensionScore(
        name="sanitizer_readiness",
        score=max(0, min(score, 10)),
        max_score=10,
        findings=findings,
        repair_hint=(
            "Fix syntax issues and avoid blanket exception handling."
            if score < 7 else ""
        ),
    )


def grade_harness_v2(
    source: str,
    language: str = "c",
    *,
    target_symbols: list[str] | None = None,
) -> HarnessGradeV2:
    """Grade a fuzz harness across 6 static quality dimensions."""
    if not isinstance(source, str) or not source.strip():
        dims: list[DimensionScore] = [
            DimensionScore("api_call_depth", 0, 20, ["Harness source is empty"]),
            DimensionScore("input_consumption", 0, 20, ["Harness source is empty"]),
            DimensionScore("determinism", 0, 20, ["Harness source is empty"]),
            DimensionScore("state_reset_hygiene", 0, 15, ["Harness source is empty"]),
            DimensionScore("oom_timeout_guard", 0, 15, ["Harness source is empty"]),
            DimensionScore("sanitizer_readiness", 0, 10, ["Harness source is empty"]),
        ]
        return HarnessGradeV2(
            language=language,
            total_score=0,
            letter_grade="F",
            dimensions=dims,
            repair_hints=["Harness source is empty; provide a valid fuzz target entrypoint."],
            passed=False,
        )

    # Cap input length
    if len(source) > _MAX_INPUT:
        source = source[:_MAX_INPUT]

    dims: list[DimensionScore] = [
        _score_api_call_depth(source, target_symbols),
        _score_input_consumption(source),
        _score_determinism(source),
        _score_state_reset_hygiene(source),
        _score_oom_timeout_guard(source),
        _score_sanitizer_readiness(source),
    ]

    total = sum(d.score for d in dims)
    # Clamp to 0..100
    total = max(0, min(100, total))
    hints = [d.repair_hint for d in dims if d.repair_hint]

    return HarnessGradeV2(
        language=language,
        total_score=total,
        letter_grade=_letter(total),
        dimensions=dims,
        repair_hints=hints,
        passed=total >= 60,
    )