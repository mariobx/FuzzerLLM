"""M9 Stage 1b-6: per-target pipeline orchestrator.

Drives a single :class:`TargetCandidate` through triage (Stage 1b), harness
synthesis (Stage 2), the self-healing repair loop (Stages 3-5), bounded
fuzzing (Stage 6), and trajectory export, with deferred directory creation,
checkpoint resume, run-level metadata indexing, and CSV metrics.

Key invariants:
- The per-target directory is NOT created until Stage 1b confirms the
  candidate is fuzzable (no empty target folders for filtered targets).
- ``CostBudgetExceededError`` always propagates to the caller, after the
  CSV/index rows have been preserved.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from atheris_llm.cost_tracker import GLOBAL_COST_TRACKER, CostBudgetExceededError
from atheris_llm.harness_synthesis.dspy_harness_synthesizer import synthesize_harness_spec
from atheris_llm.intermediate_representation.harness_ast_validator import validate_harness_spec
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.kb.atheris_kb import AtherisKnowledgeBase
from atheris_llm.logging_config import RunMetricsCSVLogger
from atheris_llm.pipeline_events import GLOBAL_EVENT_BUS
from atheris_llm.system_config import StageLLMConfig
from atheris_llm.target_ingestion.dspy_target_router import (
    TargetTriageDecision,
    triage_target,
)
from atheris_llm.target_ingestion.target_discovery import TargetCandidate
from atheris_llm.verification_engine.fuzz_runner import (
    FuzzRunResult,
    run_bounded_fuzz,
)
from atheris_llm.verification_engine.repair_loop import (
    RepairLoopResult,
    run_self_healing_repair_loop,
)
from atheris_llm.verification_engine.trajectory_exporter import (
    grade_quality_tier,
    update_run_metadata_index,
    write_trajectory_bundle,
)

logger = logging.getLogger(__name__)

TRIAGE_CHECKPOINT = Path("context") / "triage_decision.json"  # relative to target_dir


class TargetExecutionSummary(BaseModel):
    """Compact outcome record for one target's pipeline run."""

    target_id: str
    slug: str
    status: Literal["completed", "filtered", "failed"]
    quality_tier: str = ""
    strategy: str = ""
    preflight_classification: str = ""
    repair_attempts: int = 0
    cov_edges: int = 0
    fuzz_runs: int = 0
    has_target_bug: bool = False
    has_harness_bug: bool = False
    cost_usd: float = 0.0
    duration_seconds: float = 0.0
    reason: str = ""
    trajectory_path: str | None = None


def _load_triage_checkpoint(path: Path) -> TargetTriageDecision | None:
    """Load a persisted triage decision; returns None when unreadable."""
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.debug("Triage checkpoint %s unreadable (%s); re-triaging", path, exc)
        return None
    if not isinstance(payload, dict):
        logger.debug("Triage checkpoint %s has unexpected shape; re-triaging", path)
        return None
    return TargetTriageDecision.model_validate(payload)


def _load_spec_checkpoint(path: Path) -> AtherisHarnessSpec | None:
    """Load a persisted initial harness spec; returns None when unreadable."""
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.debug("Spec checkpoint %s unreadable (%s); re-synthesizing", path, exc)
        return None
    if not isinstance(payload, dict):
        logger.debug("Spec checkpoint %s has unexpected shape; re-synthesizing", path)
        return None
    return AtherisHarnessSpec.model_validate(payload)


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)


def _csv_row(
    summary: TargetExecutionSummary, status: str, cost_summary: dict[str, Any]
) -> dict[str, Any]:
    return {
        "target_id": summary.target_id,
        "slug": summary.slug,
        "status": status,
        "quality_tier": summary.quality_tier,
        "strategy": summary.strategy,
        "preflight_classification": summary.preflight_classification,
        "repair_attempts": summary.repair_attempts,
        "cov_edges": summary.cov_edges,
        "fuzz_runs": summary.fuzz_runs,
        "has_target_bug": summary.has_target_bug,
        "has_harness_bug": summary.has_harness_bug,
        "prompt_tokens": cost_summary.get("prompt_tokens", 0),
        "completion_tokens": cost_summary.get("completion_tokens", 0),
        "total_tokens": cost_summary.get("total_tokens", 0),
        "cost_usd": cost_summary.get("cost_usd", 0.0),
        "duration_seconds": summary.duration_seconds,
        "reason": summary.reason,
    }


def run_target_pipeline(
    candidate: TargetCandidate,
    run_root_dir: Path,
    stage_configs: dict[str, StageLLMConfig],
    *,
    fuzz_seconds: int = 15,
    max_repairs: int = 6,
    use_llm_triage: bool = True,
    resume_checkpoints: bool = True,
    preflight_runs: int = 50,
    preflight_timeout: int = 20,
    max_target_cost_usd: float | None = None,
    csv_logger: RunMetricsCSVLogger | None = None,
    kb: AtherisKnowledgeBase | None = None,
    lm_overrides: dict[str, Any] | None = None,
    python_executable: str | None = None,
) -> TargetExecutionSummary:
    """Run the full Stage 1b-6 pipeline for one target candidate.

    Returns a :class:`TargetExecutionSummary`.  ``CostBudgetExceededError``
    is never swallowed: the CSV row and metadata index are preserved first,
    then the error is re-raised for the caller to halt the run.
    """
    started = time.monotonic()
    run_root_dir = Path(run_root_dir)
    lm_overrides = lm_overrides or {}
    router_lm = lm_overrides.get("router")
    synthesize_lm = lm_overrides.get("synthesize")
    repair_lm = lm_overrides.get("repair")

    GLOBAL_COST_TRACKER.reset_target(candidate.target_id)
    if max_target_cost_usd is not None:
        GLOBAL_COST_TRACKER.set_limits(max_target_cost_usd=max_target_cost_usd)

    def emit(event_type: str, stage: str, payload: dict[str, Any] | None = None) -> None:
        GLOBAL_EVENT_BUS.emit(
            event_type,
            target_id=candidate.target_id,
            slug=candidate.slug,
            stage=stage,
            payload=payload or {},
        )

    # ------------------------------------------------------------------ #
    # Stage 1b: triage (deferred directory creation — no empty folders).
    # ------------------------------------------------------------------ #
    triage_path = run_root_dir / candidate.slug / TRIAGE_CHECKPOINT
    triage: TargetTriageDecision | None = None
    if resume_checkpoints and triage_path.exists():
        triage = _load_triage_checkpoint(triage_path)

    if triage is None:
        emit("target_triage_started", "1b")
        triage = triage_target(
            candidate,
            stage_configs["router"],
            cost_tracker=GLOBAL_COST_TRACKER,
            use_llm=use_llm_triage,
            lm_override=router_lm,
        )
        emit(
            "target_triage_completed",
            "1b",
            {
                "is_fuzzable": triage.is_fuzzable,
                "recommended_strategy": triage.recommended_strategy,
            },
        )

    if not triage.is_fuzzable:
        reason = triage.ineligibility_reason or triage.rationale or "triage rejected target"
        duration = time.monotonic() - started
        summary = TargetExecutionSummary(
            target_id=candidate.target_id,
            slug=candidate.slug,
            status="filtered",
            strategy=triage.recommended_strategy,
            duration_seconds=duration,
            reason=reason,
        )
        filtered_entry: dict[str, Any] = {
            "target_id": candidate.target_id,
            "slug": candidate.slug,
            "file_path": candidate.file_path,
            "reason": reason,
            "stage": "1b",
        }
        update_run_metadata_index(run_root_dir, filtered_entry=filtered_entry)
        GLOBAL_EVENT_BUS.record_filtered_target(filtered_entry)
        if csv_logger is not None:
            csv_logger.upsert_row(
                _csv_row(summary, "filtered", GLOBAL_COST_TRACKER.get_target_summary())
            )
        return summary

    # ------------------------------------------------------------------ #
    # 4-zone target directory (created only now that the target is eligible).
    # ------------------------------------------------------------------ #
    target_dir = run_root_dir / candidate.slug
    harness_dir = target_dir / "harness"
    crashes_dir = target_dir / "crashes"
    context_dir = target_dir / "context"
    metadata_dir = target_dir / "metadata"
    for zone in (harness_dir, crashes_dir, context_dir, metadata_dir):
        zone.mkdir(parents=True, exist_ok=True)

    _write_json(context_dir / "triage_decision.json", triage.model_dump(mode="json"))
    # Frozen source context snapshot (per the 4-zone layout contract).
    context_module = context_dir / "target_context.py"
    context_module.write_text(
        "#!/usr/bin/env python3\n"
        '"""Frozen source context snapshot for target '
        f'{candidate.target_id}."""\n\n'
        "TARGET_ID = " + repr(candidate.target_id) + "\n"
        "TARGET_SIGNATURE = " + repr(candidate.signature) + "\n\n"
        "# --- target source ---\n" + candidate.code + "\n\n"
        "# --- surrounding context ---\n" + candidate.context_code + "\n",
        encoding="utf-8",
    )

    events_jsonl = metadata_dir / "events.jsonl"
    GLOBAL_EVENT_BUS.begin_target(candidate.target_id, candidate.slug, events_jsonl)
    emit("target_dir_initialized", "1b", {"target_dir": str(target_dir)})

    # ------------------------------------------------------------------ #
    # Stages 2-6 (budget errors preserved below before propagating).
    # ------------------------------------------------------------------ #
    try:
        # Stage 2: harness spec synthesis.
        emit("harness_synthesis_started", "2")
        spec_path = metadata_dir / "initial_spec.json"
        initial_spec: AtherisHarnessSpec | None = None
        if resume_checkpoints and spec_path.exists():
            initial_spec = _load_spec_checkpoint(spec_path)
        if initial_spec is None:
            kb_context = ""
            if kb is not None:
                kb_results = kb.search(
                    candidate.signature + " " + triage.recommended_strategy, top_k=2
                )
                kb_context = kb.format_context(kb_results)
            initial_spec, _synth_error = synthesize_harness_spec(
                candidate,
                triage,
                stage_configs["synthesize"],
                kb_context,
                cost_tracker=GLOBAL_COST_TRACKER,
                lm_override=synthesize_lm,
            )
            _write_json(spec_path, initial_spec.model_dump(mode="json"))
        emit("harness_synthesis_completed", "2", {"spec_path": str(spec_path)})

        # Stages 3-5: self-healing repair loop (emit/preflight/diagnose/repair).
        emit("repair_loop_started", "3-5", {"max_attempts": max_repairs})

        def _repair_event(event_type: str, payload: dict[str, Any]) -> None:
            GLOBAL_EVENT_BUS.emit(
                event_type,
                target_id=candidate.target_id,
                slug=candidate.slug,
                stage="3-5",
                payload=payload,
            )

        repair_result: RepairLoopResult = run_self_healing_repair_loop(
            initial_spec,
            candidate,
            harness_dir,
            stage_configs["repair"],
            kb=kb,
            max_attempts=max_repairs,
            preflight_runs=preflight_runs,
            preflight_timeout=preflight_timeout,
            cost_tracker=GLOBAL_COST_TRACKER,
            lm_override=repair_lm,
            event_callback=_repair_event,
            python_executable=python_executable,
        )
        emit(
            "repair_loop_completed",
            "3-5",
            {
                "attempts": len(repair_result.attempts),
                "classification": repair_result.final_preflight.classification,
                "passed": repair_result.final_preflight.passed,
            },
        )

        # Stage 6: bounded fuzzing (only for passing/target-bug harnesses).
        fuzz_result: FuzzRunResult | None = None
        preflight = repair_result.final_preflight
        if preflight.passed or preflight.classification == "TARGET_BUG":
            emit("bounded_fuzz_started", "6", {"max_total_time": fuzz_seconds})
            harness_path = harness_dir / "atheris_harness.py"
            dict_path = harness_dir / "fuzz.dict"
            fuzz_result = run_bounded_fuzz(
                harness_path,
                Path(candidate.source_root),
                Path(candidate.file_path),
                crashes_dir,
                seed_dir=harness_dir / "seeds",
                max_total_time=fuzz_seconds,
                dict_path=dict_path if dict_path.exists() else None,
                python_executable=python_executable,
            )
            emit(
                "bounded_fuzz_completed",
                "6",
                {
                    "completed": fuzz_result.completed,
                    "runs": fuzz_result.runs,
                    "cov_edges": fuzz_result.cov_edges,
                    "has_target_bug": fuzz_result.has_target_bug,
                    "has_harness_bug": fuzz_result.has_harness_bug,
                },
            )
        else:
            emit(
                "bounded_fuzz_skipped",
                "6",
                {"classification": preflight.classification, "reason": "preflight not passed"},
            )

        # Stage 6 export: trajectory bundle, tier grading, index + CSV rows.
        duration = time.monotonic() - started
        final_spec = repair_result.final_spec
        ast_validation = validate_harness_spec(final_spec)
        cost_summary = GLOBAL_COST_TRACKER.get_target_summary()
        trajectory_path = write_trajectory_bundle(
            target_dir,
            candidate,
            triage,
            final_spec,
            ast_validation,
            repair_result,
            fuzz_result,
            cost_summary,
            duration,
        )
        quality_tier, tier_reasons = grade_quality_tier(
            preflight, fuzz_result, final_spec, ast_validation
        )
        emit(
            "trajectory_exported",
            "6",
            {
                "trajectory_path": str(trajectory_path),
                "quality_tier": quality_tier,
                "tier_reasons": tier_reasons,
            },
        )

        summary = TargetExecutionSummary(
            target_id=candidate.target_id,
            slug=candidate.slug,
            status="completed",
            quality_tier=quality_tier,
            strategy=triage.recommended_strategy,
            preflight_classification=preflight.classification,
            repair_attempts=len(repair_result.attempts),
            cov_edges=(fuzz_result.cov_edges if fuzz_result is not None else preflight.cov_edges),
            fuzz_runs=(fuzz_result.runs if fuzz_result is not None else 0),
            has_target_bug=bool(fuzz_result is not None and fuzz_result.has_target_bug),
            has_harness_bug=bool(fuzz_result is not None and fuzz_result.has_harness_bug),
            cost_usd=float(cost_summary.get("cost_usd", 0.0)),
            duration_seconds=duration,
            reason="; ".join(tier_reasons),
            trajectory_path=str(trajectory_path),
        )
        accepted_entry: dict[str, Any] = {
            "target_id": candidate.target_id,
            "slug": candidate.slug,
            "file_path": candidate.file_path,
            "quality_tier": quality_tier,
            "strategy": triage.recommended_strategy,
            "preflight_classification": preflight.classification,
            "repair_attempts": len(repair_result.attempts),
            "trajectory_path": str(trajectory_path),
        }
        update_run_metadata_index(run_root_dir, accepted_entry=accepted_entry)
        GLOBAL_EVENT_BUS.record_tab_summary(
            {
                "target_id": candidate.target_id,
                "slug": candidate.slug,
                "status": "completed",
                "quality_tier": quality_tier,
                "preflight_classification": preflight.classification,
                "repair_attempts": len(repair_result.attempts),
                "cov_edges": summary.cov_edges,
                "fuzz_runs": summary.fuzz_runs,
                "has_target_bug": summary.has_target_bug,
                "has_harness_bug": summary.has_harness_bug,
                "cost_usd": summary.cost_usd,
                "duration_seconds": duration,
            }
        )
        if csv_logger is not None:
            csv_logger.upsert_row(_csv_row(summary, "completed", cost_summary))
        return summary
    except CostBudgetExceededError as exc:
        # Preserve observability rows before the budget error propagates.
        duration = time.monotonic() - started
        cost_summary = GLOBAL_COST_TRACKER.get_target_summary()
        summary = TargetExecutionSummary(
            target_id=candidate.target_id,
            slug=candidate.slug,
            status="failed",
            strategy=triage.recommended_strategy,
            cost_usd=float(cost_summary.get("cost_usd", 0.0)),
            duration_seconds=duration,
            reason=f"cost budget exceeded: {exc}",
        )
        update_run_metadata_index(
            run_root_dir,
            accepted_entry={
                "target_id": candidate.target_id,
                "slug": candidate.slug,
                "file_path": candidate.file_path,
                "quality_tier": "FAILED",
                "strategy": summary.strategy,
                "reason": summary.reason,
            },
        )
        GLOBAL_EVENT_BUS.record_tab_summary(
            {
                "target_id": candidate.target_id,
                "slug": candidate.slug,
                "status": "failed",
                "reason": summary.reason,
                "cost_usd": summary.cost_usd,
                "duration_seconds": duration,
            }
        )
        if csv_logger is not None:
            csv_logger.upsert_row(_csv_row(summary, "failed", cost_summary))
        raise