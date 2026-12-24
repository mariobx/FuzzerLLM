"""Stage 5: cycle-aware self-healing repair loop for Atheris harness specs.

Orchestrates the repair cycle: preflight -> diagnose -> KB retrieval -> LLM
repair (via :mod:`dspy_harness_repair`) -> regression audit -> re-emit ->
re-preflight, bounded by ``max_attempts``.

Cycle awareness: every spec ever tried is tracked by its canonical hash. If
the LLM proposes a spec that was already seen (or the current spec was already
seen after a prior repair attempt), the next repair call is flagged with
``cycle_detected=True`` and gets a floored temperature plus an explicit
anti-oscillation warning.

Safety rails:
- ``CLEAN`` and ``TARGET_BUG`` preflight classifications stop the loop
  immediately; a real target bug must never be "repaired away".
- Candidates that weaken the baseline (regression audit failure) are rejected
  without changing the baseline and feed the violation list back as feedback.
- ``CostBudgetExceededError`` always propagates so the pipeline can halt.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from atheris_llm.code_generation.harness_emitter import (
    HarnessEmissionError,
    write_harness_bundle,
)
from atheris_llm.cost_tracker import CostBudgetExceededError, PipelineCostTracker
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.kb.atheris_kb import AtherisKnowledgeBase
from atheris_llm.system_config import StageLLMConfig
from atheris_llm.target_ingestion.target_discovery import TargetCandidate
from atheris_llm.verification_engine.dspy_harness_repair import repair_harness_spec
from atheris_llm.verification_engine.harness_regression_guard import audit_harness_regression
from atheris_llm.verification_engine.preflight_gate import PreflightResult, run_preflight_check


class RepairAttemptRecord(BaseModel):
    """One recorded iteration of the self-healing repair loop."""

    attempt: int
    rejected_spec: AtherisHarnessSpec
    diagnostic: str
    kb_doc_ids: list[str] = Field(default_factory=list)
    cycle_detected: bool = False
    regression_rejected: bool = False
    regression_violations: list[str] = Field(default_factory=list)
    candidate_spec: AtherisHarnessSpec | None = None
    preflight_passed: bool = False
    classification: str = ""


class RepairLoopResult(BaseModel):
    """Final state of a self-healing repair loop run."""

    final_spec: AtherisHarnessSpec
    final_preflight: PreflightResult
    attempts: list[RepairAttemptRecord] = Field(default_factory=list)
    cycles_detected: int = 0
    regression_rejections: int = 0


def _preflight_failure_result(diagnostic: str) -> PreflightResult:
    """Build a HARNESS_DEFECT preflight result for emission-level failures."""
    return PreflightResult(
        passed=False,
        classification="HARNESS_DEFECT",
        exit_code=-1,
        error_category="HARNESS_EMISSIONERROR",
        diagnostic=diagnostic[:1200],
    )


def run_self_healing_repair_loop(
    initial_spec: AtherisHarnessSpec,
    candidate: TargetCandidate,
    harness_dir: Path,
    llm_cfg: StageLLMConfig,
    *,
    kb: AtherisKnowledgeBase | None = None,
    max_attempts: int = 6,
    preflight_runs: int = 50,
    preflight_timeout: int = 20,
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
    python_executable: str | None = None,
) -> RepairLoopResult:
    """Run the bounded self-healing repair loop for one harness spec.

    Returns a :class:`RepairLoopResult` with the best spec found and every
    attempt recorded. Stops early on ``CLEAN``/``TARGET_BUG`` preflight or
    when ``max_attempts`` is exhausted; budget overruns propagate.
    """
    # Emit the initial bundle; an emission failure is itself a repairable
    # HARNESS_DEFECT, so Stage 5 can try to fix it like any other defect.
    emission_error = ""
    try:
        bundle: dict[str, Path] | None = write_harness_bundle(
            initial_spec, candidate, harness_dir
        )
    except HarnessEmissionError as exc:
        bundle = None
        emission_error = str(exc)

    if bundle is not None:
        preflight = run_preflight_check(
            bundle["harness"],
            Path(candidate.source_root),
            Path(candidate.file_path),
            python_executable=python_executable,
            runs=preflight_runs,
            timeout_seconds=preflight_timeout,
        )
    else:
        preflight = _preflight_failure_result(emission_error)

    seen_hashes: set[str] = {initial_spec.canonical_hash()}
    baseline_spec = initial_spec
    current_spec = initial_spec
    current_preflight = preflight
    feedback_extra = ""

    attempts: list[RepairAttemptRecord] = []
    cycles_detected = 0
    regression_rejections = 0
    next_cycle_hit = False

    for attempt in range(1, max_attempts + 1):
        if current_preflight.classification in ("CLEAN", "TARGET_BUG"):
            break

        diagnostic = current_preflight.diagnostic
        if feedback_extra:
            diagnostic = diagnostic + "\n" + feedback_extra

        kb_handle = kb if kb is not None else AtherisKnowledgeBase()
        kb_results = kb_handle.search(diagnostic, top_k=3)
        kb_doc_ids = [result.doc.doc_id for result in kb_results]
        kb_context = kb_handle.format_context(kb_results)

        prior_attempts: list[dict[str, Any]] = [
            {
                "attempt": record.attempt,
                "diagnostic": record.diagnostic,
                "rejected_spec_hash": record.rejected_spec.canonical_hash(),
                "candidate_spec_hash": (
                    record.candidate_spec.canonical_hash()
                    if record.candidate_spec is not None
                    else None
                ),
                "regression_rejected": record.regression_rejected,
                "regression_violations": record.regression_violations,
                "classification": record.classification,
            }
            for record in attempts
        ]

        cycle_hit = next_cycle_hit
        next_cycle_hit = False
        rejected_spec = current_spec

        try:
            candidate_spec = repair_harness_spec(
                current_spec,
                candidate,
                diagnostic,
                kb_context,
                prior_attempts,
                llm_cfg,
                temperature_override=0.6 if cycle_hit else None,
                cycle_detected=cycle_hit,
                cost_tracker=cost_tracker,
                lm_override=lm_override,
            )
        except CostBudgetExceededError:
            raise
        except ValueError as exc:
            record = RepairAttemptRecord(
                attempt=attempt,
                rejected_spec=rejected_spec,
                diagnostic=diagnostic,
                kb_doc_ids=kb_doc_ids,
                cycle_detected=cycle_hit,
                classification="REPAIR_PARSE_ERROR",
            )
            attempts.append(record)
            feedback_extra = f"Previous repair attempt produced invalid output: {exc}"
            if event_callback is not None:
                event_callback("repair_failed", {"attempt": attempt, "error": str(exc)})
            continue

        if candidate_spec.canonical_hash() in seen_hashes:
            cycles_detected += 1
            next_cycle_hit = True
            record_cycle = True
        else:
            record_cycle = cycle_hit

        audit = audit_harness_regression(baseline_spec, candidate_spec)
        if not audit.passed:
            regression_rejections += 1
            feedback_extra = audit.format_diagnostic()
            attempts.append(
                RepairAttemptRecord(
                    attempt=attempt,
                    rejected_spec=current_spec,
                    diagnostic=diagnostic,
                    kb_doc_ids=kb_doc_ids,
                    cycle_detected=record_cycle,
                    regression_rejected=True,
                    regression_violations=list(audit.violations),
                    candidate_spec=candidate_spec,
                    classification="REGRESSION_REJECTED",
                )
            )
            if event_callback is not None:
                event_callback(
                    "repair_regression_rejected",
                    {"attempt": attempt, "violations": list(audit.violations)},
                )
            continue

        try:
            candidate_bundle = write_harness_bundle(candidate_spec, candidate, harness_dir)
        except HarnessEmissionError as exc:
            feedback_extra = f"Candidate harness failed to emit: {exc}"
            attempts.append(
                RepairAttemptRecord(
                    attempt=attempt,
                    rejected_spec=current_spec,
                    diagnostic=diagnostic,
                    kb_doc_ids=kb_doc_ids,
                    cycle_detected=record_cycle,
                    candidate_spec=candidate_spec,
                    classification="EMISSION_ERROR",
                )
            )
            if event_callback is not None:
                event_callback("repair_emission_failed", {"attempt": attempt, "error": str(exc)})
            continue

        candidate_preflight = run_preflight_check(
            candidate_bundle["harness"],
            Path(candidate.source_root),
            Path(candidate.file_path),
            python_executable=python_executable,
            runs=preflight_runs,
            timeout_seconds=preflight_timeout,
        )

        seen_hashes.add(candidate_spec.canonical_hash())
        current_spec = candidate_spec
        current_preflight = candidate_preflight
        if candidate_preflight.classification != "HARNESS_DEFECT":
            baseline_spec = candidate_spec
        feedback_extra = ""

        attempts.append(
            RepairAttemptRecord(
                attempt=attempt,
                rejected_spec=rejected_spec,
                diagnostic=diagnostic,
                kb_doc_ids=kb_doc_ids,
                cycle_detected=record_cycle,
                candidate_spec=candidate_spec,
                preflight_passed=candidate_preflight.passed,
                classification=candidate_preflight.classification,
            )
        )
        if event_callback is not None:
            event_callback(
                "repair_attempt",
                {
                    "attempt": attempt,
                    "classification": candidate_preflight.classification,
                    "passed": candidate_preflight.passed,
                    "cycle_detected": record_cycle,
                },
            )

    return RepairLoopResult(
        final_spec=current_spec,
        final_preflight=current_preflight,
        attempts=attempts,
        cycles_detected=cycles_detected,
        regression_rejections=regression_rejections,
    )


__all__ = [
    "RepairAttemptRecord",
    "RepairLoopResult",
    "run_self_healing_repair_loop",
]