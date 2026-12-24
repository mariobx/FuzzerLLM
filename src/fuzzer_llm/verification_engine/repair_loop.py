"""Stage 5: cycle-aware self-healing repair loop for Atheris harness specs.

Orchestrates the repair cycle: diagnose -> KB retrieval -> LLM repair (via
``repair_fn``) -> static validation + regression audit -> re-emit -> re-validate,
bounded by ``max_repairs``.

Every candidate is validated *purely* with static checks -- no subprocess
execution:

- :func:`~fuzzer_llm.intermediate_representation.harness_ast_validator.validate_harness_spec`
  checks the spec's own structure.
- :func:`~fuzzer_llm.verification_engine.harness_regression_guard.audit_harness_regression`
  checks the spec against the current baseline.

Each candidate receives a ``static_status``:

- ``CLEAN`` -- static validation and the regression guard both pass with no
  violations. The loop stops immediately; a clean spec must never be
  "repaired away".
- ``HARNESS_DEFECT`` -- violations exist. They are fed back to ``repair_fn``
  (up to ``max_repairs`` times) so the LLM can fix them.
- ``UNVERIFIED`` -- the candidate could not be statically validated at all
  (e.g. it failed to parse), so its status cannot be determined.

Cycle awareness: every spec ever tried is tracked by its canonical hash. If
the LLM proposes a spec that was already seen, the next repair call is flagged
with ``cycle_detected=True`` and gets a floored temperature plus an explicit
anti-oscillation warning.

``CostBudgetExceededError`` always propagates so the pipeline can halt.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from fuzzer_llm.cost_tracker import CostBudgetExceededError, PipelineCostTracker
from fuzzer_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.kb.atheris_kb import AtherisKnowledgeBase
from fuzzer_llm.system_config import StageLLMConfig
from fuzzer_llm.target_ingestion.target_discovery import TargetCandidate
from fuzzer_llm.verification_engine.dspy_harness_repair import repair_harness_spec
from fuzzer_llm.verification_engine.harness_regression_guard import audit_harness_regression

StaticStatus = Literal["CLEAN", "HARNESS_DEFECT", "UNVERIFIED"]
RepairFn = Callable[..., AtherisHarnessSpec]


class RepairAttemptRecord(BaseModel):
    """One recorded iteration of the self-healing repair loop."""

    attempt: int
    rejected_spec: AtherisHarnessSpec
    diagnostic: str
    kb_doc_ids: list[str] = Field(default_factory=list)
    candidate_spec: AtherisHarnessSpec | None = None
    regression_violations: list[str] = Field(default_factory=list)
    regression_rejected: bool = False
    cycle_detected: bool = False
    static_status: StaticStatus = "UNVERIFIED"


class RepairLoopResult(BaseModel):
    """Final state of a self-healing repair loop run."""

    final_spec: AtherisHarnessSpec
    final_status: StaticStatus = "CLEAN"
    attempts: list[RepairAttemptRecord] = Field(default_factory=list)
    cycles_detected: int = 0
    regression_rejections: int = 0


def run_self_healing_repair_loop(
    initial_spec: AtherisHarnessSpec,
    candidate: TargetCandidate,
    harness_dir: Path,
    llm_cfg: StageLLMConfig,
    *,
    kb: AtherisKnowledgeBase | None = None,
    max_repairs: int = 6,
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
    repair_fn: RepairFn | None = None,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
) -> RepairLoopResult:
    """Run the bounded self-healing repair loop for one harness spec.

    Returns a :class:`RepairLoopResult` with the best spec found and every
    attempt recorded. Stops early on a ``CLEAN`` static status; budget
    overruns propagate.
    """
    active_repair_fn = repair_fn if repair_fn is not None else repair_harness_spec
    seen_hashes: set[str] = {initial_spec.canonical_hash()}
    baseline_spec = initial_spec
    current_spec = initial_spec

    attempts: list[RepairAttemptRecord] = []
    cycles_detected = 0
    regression_rejections = 0
    cycle_pending = False
    feedback_extra = ""
    static_status: StaticStatus = "UNVERIFIED"

    for attempt in range(1, max_repairs + 1):
        static = validate_harness_spec(current_spec)
        static_violations = [
            f"{iss.code}: {iss.message}" if hasattr(iss, "code") and hasattr(iss, "message") else str(iss)
            for iss in static.issues
        ]

        if static.is_valid and not static_violations:
            static_status = "CLEAN"
            break

        static_status = "HARNESS_DEFECT"
        diagnostic = "\n".join(static_violations)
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
                "regression_violations": record.regression_violations,
                "static_status": record.static_status,
            }
            for record in attempts
        ]

        repair_kwargs: dict[str, Any] = {
            "cost_tracker": cost_tracker,
            "lm_override": lm_override,
        }
        if cycle_pending:
            repair_kwargs["cycle_detected"] = True
            repair_kwargs["temperature_override"] = max(llm_cfg.temperature, 0.5)

        try:
            candidate_spec = active_repair_fn(
                current_spec,
                candidate,
                diagnostic,
                kb_context,
                prior_attempts,
                llm_cfg,
                **repair_kwargs,
            )
        except CostBudgetExceededError:
            raise
        except ValueError as exc:
            attempts.append(
                RepairAttemptRecord(
                    attempt=attempt,
                    rejected_spec=current_spec,
                    diagnostic=diagnostic,
                    kb_doc_ids=kb_doc_ids,
                    candidate_spec=None,
                    static_status="UNVERIFIED",
                )
            )
            feedback_extra = f"Previous repair attempt produced invalid output: {exc}"
            if event_callback is not None:
                event_callback("repair_failed", {"attempt": attempt, "error": str(exc)})
            continue

        cand_hash = candidate_spec.canonical_hash()
        is_cycle = cand_hash in seen_hashes
        if is_cycle:
            cycles_detected += 1
        cycle_pending = is_cycle
        seen_hashes.add(cand_hash)

        audit = audit_harness_regression(baseline_spec, candidate_spec)
        audit_violations: list[str] = list(getattr(audit, "violations", None) or [])
        is_regression = bool(audit_violations) and not getattr(audit, "passed", True)
        if is_regression:
            regression_rejections += 1
            feedback_extra = (
                "Regression guard rejected weakening patch:\n" + "\n".join(audit_violations)
            )
            attempts.append(
                RepairAttemptRecord(
                    attempt=attempt,
                    rejected_spec=current_spec,
                    diagnostic=diagnostic,
                    kb_doc_ids=kb_doc_ids,
                    candidate_spec=candidate_spec,
                    regression_violations=audit_violations,
                    regression_rejected=True,
                    cycle_detected=is_cycle,
                    static_status="HARNESS_DEFECT",
                )
            )
            if event_callback is not None:
                event_callback(
                    "repair_attempt",
                    {
                        "attempt": attempt,
                        "static_status": "HARNESS_DEFECT",
                        "cycle_detected": is_cycle,
                        "regression_rejected": True,
                    },
                )
            continue

        rejected_spec = current_spec
        current_spec = candidate_spec
        feedback_extra = ""

        attempts.append(
            RepairAttemptRecord(
                attempt=attempt,
                rejected_spec=rejected_spec,
                diagnostic=diagnostic,
                kb_doc_ids=kb_doc_ids,
                candidate_spec=candidate_spec,
                regression_violations=audit_violations,
                cycle_detected=is_cycle,
                static_status=static_status,
            )
        )
        if event_callback is not None:
            event_callback(
                "repair_attempt",
                {
                    "attempt": attempt,
                    "static_status": static_status,
                    "cycle_detected": is_cycle,
                },
            )

    return RepairLoopResult(
        final_spec=current_spec,
        final_status=static_status,
        attempts=attempts,
        cycles_detected=cycles_detected,
        regression_rejections=regression_rejections,
    )


__all__ = [
    "RepairAttemptRecord",
    "RepairLoopResult",
    "run_self_healing_repair_loop",
]
