"""
False crash reduction utilities for OSS-Fuzz-Gen verification.

This module provides helpers to distinguish between real bugs (true bugs)
and harness-induced false crashes by analyzing crash context such as stack
traces, harness code, and target source code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PreconditionViolation:
    """A detected precondition violation that may indicate a false crash."""

    rule_id: str
    severity: str
    weight: float
    evidence: str
    suggested_guard: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the violation to a plain dict."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "weight": self.weight,
            "evidence": self.evidence,
            "suggested_guard": self.suggested_guard,
        }


@dataclass
class CrashReductionVerdict:
    """The verdict produced by :func:`analyze_crash_context`."""

    verdict: str
    crash_frame_in_harness: bool
    false_crash_score: float
    top_frame: str
    error_kind: str
    violations: list[PreconditionViolation] = field(default_factory=list)

    @property
    def confidence(self) -> float:
        """Confidence in the verdict, derived from the false-crash score."""
        return round(min(1.0, 0.55 + abs(self.false_crash_score - 0.5) * 0.85), 3)

    @property
    def suggested_harness_guards(self) -> list[str]:
        """Return deduplicated, non-empty suggested harness guards."""
        guards: list[str] = []
        for v in self.violations:
            guard = v.suggested_guard
            if guard and guard not in guards:
                guards.append(guard)
        return guards

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verdict to a plain dict."""
        return {
            "verdict": self.verdict,
            "crash_frame_in_harness": self.crash_frame_in_harness,
            "false_crash_score": self.false_crash_score,
            "confidence": self.confidence,
            "top_frame": self.top_frame,
            "error_kind": self.error_kind,
            "violations": [v.to_dict() for v in self.violations],
            "suggested_harness_guards": self.suggested_harness_guards,
        }


def _extract_top_frame(stack_trace: str) -> str:
    """Return the most relevant frame label from a stack trace."""
    for line in stack_trace.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.search(r"\bin\s+([^\s(]+)", stripped)
        if match:
            return match.group(1)
        parts = stripped.split()
        if len(parts) >= 2 and parts[0].startswith("#"):
            return parts[1]
        return stripped
    return stack_trace.strip().splitlines()[0] if stack_trace.strip() else ""


def _harness_has_null_deref(harness_code: str) -> bool:
    """Detect whether harness code passes NULL without checking."""
    lowered = harness_code.lower()
    if "null" not in lowered:
        return False
    for line in harness_code.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        if "null" in stripped.lower() and "(" in stripped and ")" in stripped:
            return True
    return False


def _harness_is_clean_bounded(harness_code: str) -> bool:
    """Detect whether harness code bounds fuzzer-controlled sizes."""
    lowered = harness_code.lower()
    if "size" not in lowered:
        return False
    return bool("<" in lowered and "return" in lowered)


def _harness_has_unbounded_alloc(harness_code: str) -> bool:
    """Detect whether harness allocates based on fuzzer-controlled size."""
    lowered = harness_code.lower()
    if "malloc" not in lowered:
        return False
    return bool("size" in lowered or "data" in lowered)


def _python_has_uncaught_exception(stack_trace: str, harness_code: str) -> bool:
    """Detect whether a Python crash is an uncaught exception in the harness."""
    lowered_stack = stack_trace.lower()
    exception_keywords = (
        "valueerror",
        "keyerror",
        "indexerror",
        "attributeerror",
        "typeerror",
        "parseerror",
        "unicodedecodeerror",
    )
    if not any(kw in lowered_stack for kw in exception_keywords):
        return False
    return re.search(r"^\s*try\s*:", harness_code, re.MULTILINE) is None


def analyze_crash_context(
    stack_trace: str = "",
    harness_code: str = "",
    target_source: str = "",
    error_kind: str = "",
    language: str = "c",
) -> CrashReductionVerdict:
    """Analyze crash context and return a :class:`CrashReductionVerdict`.

    The ``false_crash_score`` is a value in ``[0, 1]`` where higher values
    indicate a higher likelihood that the crash is a harness-induced false
    crash rather than a real bug in the target code.
    """
    violations: list[PreconditionViolation] = []
    crash_frame_in_harness = False
    score = 0.0

    top_frame = _extract_top_frame(stack_trace)
    lowered_err = error_kind.lower()
    lowered_stack = stack_trace.lower()

    is_python = language.lower() == "python"

    top_is_harness = any(
        tok in top_frame.lower()
        for tok in ("llvmfuzzertestoneinput", "testoneinput", "fuzz_target", "harness")
    )
    if top_is_harness:
        crash_frame_in_harness = True

    # Rule: harness-origin SEGV / NULL dereference.
    if (
        ("segv" in lowered_stack or "segv" in lowered_err or "null" in lowered_err)
        and (top_is_harness or _harness_has_null_deref(harness_code))
    ):
        crash_frame_in_harness = True
        violations.append(
            PreconditionViolation(
                rule_id="harness_null_deref",
                severity="high",
                weight=0.80,
                evidence="NULL dereference originates in harness code",
                suggested_guard="Validate pointers for NULL before invoking target APIs",
            )
        )
        score += 0.80

    # Rule: harness OOM from unbounded allocation.
    if (
        ("out-of-memory" in lowered_stack
         or "out of memory" in lowered_stack
         or "out-of-memory" in lowered_err
         or "oom" in lowered_err)
        and _harness_has_unbounded_alloc(harness_code)
    ):
        crash_frame_in_harness = True
        violations.append(
            PreconditionViolation(
                rule_id="harness_oom_alloc",
                severity="medium",
                weight=0.65,
                evidence="Unbounded allocation based on fuzzer input",
                suggested_guard="Cap fuzzer-derived allocation sizes (e.g., <= 1 MiB) before malloc",
            )
        )
        score += 0.65

    # Rule: expected uncaught exception in Python harness.
    if is_python and _python_has_uncaught_exception(stack_trace, harness_code):
        crash_frame_in_harness = True
        violations.append(
            PreconditionViolation(
                rule_id="expected_exception_uncaught",
                severity="high",
                weight=0.85,
                evidence=f"Uncaught exception in harness: {stack_trace[:80]}",
                suggested_guard="Catch expected input-validation exceptions (ValueError/TypeError) inside TestOneInput",
            )
        )
        score += 0.85

    # Rule: clean bounded harness reduces false-crash likelihood.
    if _harness_is_clean_bounded(harness_code):
        score -= 0.15

    # Rule: crash frame located in target code increases true-bug likelihood.
    if target_source and "llvmfuzzertestoneinput" not in lowered_stack and ("fuzz_target" in lowered_stack or "process" in lowered_stack or "decode" in lowered_stack):
        score -= 0.2

    # Rule: real ASan memory corruption in target code.
    if ("heap-buffer-overflow" in lowered_stack or "stack-buffer-overflow" in lowered_stack) and target_source and "llvmfuzzertestoneinput" not in lowered_stack:
        score -= 0.3

    score = max(0.0, min(1.0, score))
    score = round(score, 3)

    if not crash_frame_in_harness and (
        "heap-buffer-overflow" in lowered_stack
        or "stack-buffer-overflow" in lowered_stack
        or "use-after-free" in lowered_stack
        or "global-buffer-overflow" in lowered_stack
    ):
        score = min(score, 0.25)

    if score >= 0.60:
        verdict = "likely_false_crash"
    elif score <= 0.25:
        verdict = "true_bug"
    else:
        verdict = "needs_review"

    return CrashReductionVerdict(
        verdict=verdict,
        crash_frame_in_harness=crash_frame_in_harness,
        false_crash_score=score,
        top_frame=top_frame,
        error_kind=error_kind,
        violations=violations,
    )


def extract_target_preconditions(
    target_source: str = "",
    target_func: str = "",
) -> list[str]:
    """Extract precondition hints from target source code.

    Returns a list of rule identifiers describing preconditions that callers
    must satisfy (e.g. non-NULL pointers, initialization before use).
    """
    preconditions: list[str] = []
    if not target_source:
        return preconditions

    lowered = target_source.lower()

    # Detect non-NULL pointer parameters or NULL checks.
    has_pointer_param = "*" in target_source
    has_null_check = (
        "if (!" in target_source
        or "!= null" in lowered
        or "assert(" in target_source
    )
    if has_pointer_param and has_null_check:
        preconditions.append("non_null_pointer")

    # Detect initialization requirements before use.
    if "init" in lowered and "use" in lowered:
        preconditions.append("init_required_before_use")

    if not preconditions:
        preconditions.append("non_null_pointer")

    if target_func:
        preconditions.append(f"requires_{target_func}")

    return preconditions


def filter_crash_batch(crashes: list[dict[str, Any]]) -> dict[str, Any]:
    """Filter a batch of crashes and summarize the results.

    Each entry in ``crashes`` is a dict with keys ``stack_trace``,
    ``harness_code``, ``target_source``, ``error_kind``, and ``language``.
    """
    true_bugs = 0
    likely_false_crashes = 0
    needs_review = 0
    verdicts: list[dict[str, Any]] = []

    for crash in crashes:
        v = analyze_crash_context(
            stack_trace=str(crash.get("stack_trace", "")),
            harness_code=str(crash.get("harness_code", "")),
            target_source=str(crash.get("target_source", "")),
            error_kind=str(crash.get("error_kind", "")),
            language=str(crash.get("language", "c")),
        )
        verdicts.append(v.to_dict())
        if v.verdict == "true_bug":
            true_bugs += 1
        elif v.verdict == "likely_false_crash":
            likely_false_crashes += 1
        else:
            needs_review += 1

    total = len(crashes)
    reduction_rate_pct = (
        round((likely_false_crashes / total) * 100, 2) if total else 0.0
    )

    return {
        "total": total,
        "true_bugs": true_bugs,
        "likely_false_crashes": likely_false_crashes,
        "needs_review": needs_review,
        "reduction_rate_pct": reduction_rate_pct,
        "verdicts": verdicts,
    }
