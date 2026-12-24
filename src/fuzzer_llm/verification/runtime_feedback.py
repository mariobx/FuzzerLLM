"""Runtime feedback formatting and crash classification for smoke results.

Inspired by PromptFuzz (feedback-guided harness evolution) and OSS-Fuzz-Gen
(context-based crash validation): converts a :class:`SmokeResult` into crisp
repair prompts for the LLM and classifies failures as either a *harness
defect* (repairable) or a *real target bug candidate* (human triage).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Literal

from fuzzer_llm.verification.smoke_runner import SmokeResult

FailureBucket = Literal[
    "ok",
    "harness_defect",
    "oracle_too_strict",
    "instrumentation_blind",
    "target_bug_candidate",
    "resource_limit",
    "skipped",
]

_IMPORT_ERROR_KINDS = frozenset({"NameError", "ImportError", "ModuleNotFoundError"})
_SIGNATURE_ERROR_KINDS = frozenset({"TypeError", "AttributeError"})
_ORACLE_KEYWORDS = ("lossless", "whitespace")
_ORACLE_EARLY_EXECS = 200
_SIGNATURE_EARLY_EXECS = 2
_MAX_FEEDBACK_CHARS = 1500
_MAX_TAIL_CHARS = 240
_MAX_SUMMARY_CHARS = 200


@dataclass(frozen=True)
class RuntimeDiagnosis:
    """Classification of a single smoke run's outcome."""

    bucket: FailureBucket
    needs_repair: bool
    summary: str
    hints: list[str] = field(default_factory=list)
    repair_prompt_block: str = ""


def _clip(text: str, max_chars: int) -> str:
    """Collapse whitespace and clip *text* to *max_chars*."""
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 3].rstrip() + "..."


def _diagnose_ok(result: SmokeResult) -> RuntimeDiagnosis:
    return RuntimeDiagnosis(
        bucket="ok",
        needs_repair=False,
        summary=(
            f"Smoke run passed with coverage "
            f"({result.execs} execs, {result.cov_edges} edges, {result.features} ft)."
        ),
    )


def _diagnose_skipped(result: SmokeResult) -> RuntimeDiagnosis:
    return RuntimeDiagnosis(
        bucket="skipped",
        needs_repair=False,
        summary=f"Smoke verification skipped ({result.status}): {_clip(result.error_summary, 160)}",
    )


def _diagnose_blind(result: SmokeResult, target_callable: str) -> RuntimeDiagnosis:
    target = target_callable or "the target module"
    return RuntimeDiagnosis(
        bucket="instrumentation_blind",
        needs_repair=True,
        summary=(
            f"Run completed blind ({result.execs} execs, 0 coverage growth); "
            "Atheris is likely not instrumenting the target package."
        ),
        hints=[
            f"Move imports of {target} inside `with atheris.instrument_imports():` "
            "so Atheris instruments them before first use.",
            "If imports are already instrumented, verify coverage flags, the seed "
            "corpus (seeds/, fuzz.dict), and that the entry point actually calls the target.",
        ],
    )


def _diagnose_dict_error(result: SmokeResult) -> RuntimeDiagnosis:
    return RuntimeDiagnosis(
        bucket="harness_defect",
        needs_repair=True,
        summary=f"Fuzzer dictionary failed to parse: {_clip(result.error_summary, 160)}",
        hints=[
            "Use hex escapes `\\x0A`, `\\x0D`, `\\x09` in fuzz.dict for "
            "newline/CR/tab tokens; never raw `\\n` or `\\t`.",
            "Ensure every fuzz.dict line matches: `\"token\"` or `name=\"token\"`.",
        ],
    )


def _diagnose_compile_error(result: SmokeResult) -> RuntimeDiagnosis:
    return RuntimeDiagnosis(
        bucket="harness_defect",
        needs_repair=True,
        summary=f"Harness does not compile: {_clip(result.error_summary, 160)}",
        hints=[
            "Fix Python syntax/indentation in atheris_harness.py; validate with "
            "`python -m py_compile atheris_harness.py` before fuzzing.",
        ],
    )


def _diagnose_runtime_error(result: SmokeResult, target_callable: str) -> RuntimeDiagnosis:
    kind = result.error_kind
    target = target_callable or "the target callable"
    if kind in _IMPORT_ERROR_KINDS:
        return RuntimeDiagnosis(
            bucket="harness_defect",
            needs_repair=True,
            summary=f"{kind} during harness execution: {_clip(result.error_summary, 160)}",
            hints=[
                f"{kind} indicates a missing import; add the module to extra_imports "
                f"(or import it at the top of atheris_harness.py) before calling {target}.",
            ],
        )
    if kind in _SIGNATURE_ERROR_KINDS and (
        "atheris_harness.py" in result.stderr_tail or result.execs <= _SIGNATURE_EARLY_EXECS
    ):
        return RuntimeDiagnosis(
            bucket="harness_defect",
            needs_repair=True,
            summary=(
                f"{kind} raised at harness startup ({result.execs} execs): "
                f"{_clip(result.error_summary, 160)}"
            ),
            hints=[
                f"Match the exact parameter names and signature of {target}; "
                "avoid positional guesses and unguarded attribute access in the harness.",
            ],
        )
    return RuntimeDiagnosis(
        bucket="target_bug_candidate",
        needs_repair=False,
        summary=(
            f"{kind or 'runtime error'} after {result.execs} execs; "
            "not attributable to the harness — route to human triage."
        ),
        hints=[],
    )


def _diagnose_oracle_failure(result: SmokeResult, target_callable: str) -> RuntimeDiagnosis:
    summary_lower = result.error_summary.lower()
    if result.execs <= _ORACLE_EARLY_EXECS and (
        any(keyword in summary_lower for keyword in _ORACLE_KEYWORDS)
        or "AssertionError" in result.error_kind
    ):
        return RuntimeDiagnosis(
            bucket="oracle_too_strict",
            needs_repair=True,
            summary=(
                f"Oracle assertion failed after only {result.execs} execs: "
                f"{_clip(result.error_summary, 160)}"
            ),
            hints=[
                "Relax over-strict round-trip/lossless assertions; parsers and "
                "splitters often normalize whitespace, ordering, or quoting.",
                "If checking an invariant of "
                + (target_callable or "the target callable")
                + ", compare canonicalized forms instead of byte-exact output.",
            ],
        )
    return RuntimeDiagnosis(
        bucket="target_bug_candidate",
        needs_repair=False,
        summary=(
            f"Late oracle failure after {result.execs} execs "
            f"({result.error_kind}); worth human triage as a real bug candidate."
        ),
    )


def _diagnose_resource_limit(result: SmokeResult) -> RuntimeDiagnosis:
    hints = [
        "Treat as a potential ReDoS/DoS/memory bug, not a harness defect; "
        f"slowest_unit_sec={result.slowest_unit_sec:.3f}, "
        f"peak_rss_mb={result.peak_rss_mb}.",
    ]
    if result.crash_artifact:
        hints.append(f"Preserve crash artifact for triage: {result.crash_artifact}.")
    return RuntimeDiagnosis(
        bucket="resource_limit",
        needs_repair=False,
        summary=(
            f"Resource limit hit ({result.status}) after {result.execs} execs; "
            "route to human triage."
        ),
        hints=hints,
    )


_REAL_BUG_ERROR_KINDS = frozenset(
    {
        "IndexError",
        "KeyError",
        "ZeroDivisionError",
        "RecursionError",
        "OverflowError",
        "AssertionError",
        "MemoryError",
        "RuntimeError",
        "ValueError",
        "TypeError",
        "AttributeError",
    }
)


def _diagnose_crash_candidate(result: SmokeResult) -> RuntimeDiagnosis:
    kind = result.error_kind or ""
    if (
        result.execs <= _SIGNATURE_EARLY_EXECS
        and kind.endswith("Error")
        and kind not in _REAL_BUG_ERROR_KINDS
    ):
        return RuntimeDiagnosis(
            bucket="harness_defect",
            needs_repair=True,
            summary=(
                f"Missed expected domain exception ({kind}) at startup "
                f"({result.execs} execs): {_clip(result.error_summary, 160)}"
            ),
            hints=[
                f"Catch documented domain exception `{kind}` inside `TestOneInput` "
                "if it is part of the target's normal error contract.",
            ],
        )
    hints = []
    if result.crash_artifact:
        hints.append(f"Crash artifact: {result.crash_artifact}.")
    return RuntimeDiagnosis(
        bucket="target_bug_candidate",
        needs_repair=False,
        summary=(
            f"Crash candidate ({kind or 'unknown'}) after "
            f"{result.execs} execs; route to human triage."
        ),
        hints=hints,
    )


def diagnose_smoke_result(
    result: SmokeResult,
    *,
    target_callable: str = "",
) -> RuntimeDiagnosis:
    """Map a :class:`SmokeResult` to a repair/triage diagnosis.

    Harness defects (blind instrumentation, dict/compile errors, missing
    imports, signature mismatches, over-strict oracles) are flagged
    ``needs_repair=True``; everything else is either ``ok``, ``skipped``, or
    a genuine target-bug / resource-exhaustion candidate for human triage.
    """
    status = result.status
    if status == "passed_with_cov":
        diagnosis = _diagnose_ok(result)
    elif status in ("sandbox_unavailable", "unsupported_language"):
        diagnosis = _diagnose_skipped(result)
    elif status == "passed_blind":
        diagnosis = _diagnose_blind(result, target_callable)
    elif status == "dict_error":
        diagnosis = _diagnose_dict_error(result)
    elif status == "compile_error":
        diagnosis = _diagnose_compile_error(result)
    elif status == "runtime_error":
        diagnosis = _diagnose_runtime_error(result, target_callable)
    elif status == "oracle_failure":
        diagnosis = _diagnose_oracle_failure(result, target_callable)
    elif status in ("timeout", "oom"):
        diagnosis = _diagnose_resource_limit(result)
    elif status == "crash_candidate":
        diagnosis = _diagnose_crash_candidate(result)
    else:  # pragma: no cover - defensive against future SmokeStatus values.
        diagnosis = RuntimeDiagnosis(
            bucket="skipped",
            needs_repair=False,
            summary=f"Unrecognized smoke status: {status!r}.",
        )

    if diagnosis.needs_repair:
        diagnosis = replace(
            diagnosis,
            repair_prompt_block=format_runtime_feedback_for_repair(result, diagnosis),
        )
    return diagnosis


def format_runtime_feedback_for_repair(
    result: SmokeResult,
    diagnosis: RuntimeDiagnosis,
) -> str:
    """Render a compact, structured feedback block for Stage 3-5 repair prompts.

    Includes status, execs, coverage, error kind/line, bucket, and bulleted
    actionable hints. Raw env and huge traces are never included; tails and
    summaries are clipped and the whole block is capped at 1,500 chars.
    """
    lines = [
        "=== runtime feedback ===",
        f"status: {result.status}",
        f"execs: {result.execs} ({result.exec_per_sec:.1f}/s)",
        f"coverage: edges={result.cov_edges} ft={result.features} "
        f"new_units={result.new_units}",
    ]
    if result.error_kind:
        lines.append(f"error_kind: {result.error_kind}")
    if result.error_summary:
        lines.append(f"error_summary: {_clip(result.error_summary, _MAX_SUMMARY_CHARS)}")
    if result.status in ("timeout", "oom"):
        lines.append(
            f"resources: slowest_unit_sec={result.slowest_unit_sec:.3f} "
            f"peak_rss_mb={result.peak_rss_mb}"
        )
    if result.crash_artifact:
        lines.append(f"crash_artifact: {result.crash_artifact}")
    if result.stderr_tail:
        lines.append(f"stderr_tail: {_clip(result.stderr_tail, _MAX_TAIL_CHARS)}")
    lines.append(f"bucket: {diagnosis.bucket}")
    if diagnosis.hints:
        lines.append("hints:")
        lines.extend(f"- {_clip(hint, _MAX_SUMMARY_CHARS)}" for hint in diagnosis.hints)
    block = "\n".join(lines)
    return block[:_MAX_FEEDBACK_CHARS]


def summarize_smoke_batch(results: list[SmokeResult]) -> dict[str, object]:
    """Aggregate a batch of smoke results into status/bucket statistics.

    Counts results by ``status`` and diagnosed ``bucket``, totals execs,
    reports average and max ``cov_edges``, counts repairable diagnoses, and
    collects the list of target-bug candidates for human triage.
    """
    status_counts: dict[str, int] = {}
    bucket_counts: dict[str, int] = {}
    total_execs = 0
    cov_edges: list[int] = []
    needs_repair_count = 0
    bug_candidates: list[dict[str, object]] = []

    for result in results:
        status_counts[result.status] = status_counts.get(result.status, 0) + 1
        diagnosis = diagnose_smoke_result(result)
        bucket_counts[diagnosis.bucket] = bucket_counts.get(diagnosis.bucket, 0) + 1
        total_execs += result.execs
        cov_edges.append(result.cov_edges)
        if diagnosis.needs_repair:
            needs_repair_count += 1
        if diagnosis.bucket == "target_bug_candidate":
            bug_candidates.append(
                {
                    "bundle_dir": result.bundle_dir,
                    "status": result.status,
                    "error_kind": result.error_kind,
                    "crash_artifact": result.crash_artifact,
                    "execs": result.execs,
                }
            )

    avg_cov = sum(cov_edges) / len(cov_edges) if cov_edges else 0.0
    return {
        "total": len(results),
        "by_status": status_counts,
        "by_bucket": bucket_counts,
        "total_execs": total_execs,
        "avg_cov_edges": round(avg_cov, 2),
        "max_cov_edges": max(cov_edges, default=0),
        "needs_repair": needs_repair_count,
        "target_bug_candidates": bug_candidates,
    }
