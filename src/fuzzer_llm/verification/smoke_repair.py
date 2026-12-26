from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.compiler_triage import enrich_with_lsp_context, triage_compiler_stderr
from fuzzer_llm.verification.coverage_feedback import build_coverage_mutation_plan
from fuzzer_llm.verification.runtime_feedback import RuntimeDiagnosis, diagnose_smoke_result
from fuzzer_llm.verification.smoke_runner import SmokeResult


@dataclass
class RepairLoopResult:
    bundle_dir: str
    attempts: int
    initial_result: SmokeResult
    final_result: SmokeResult
    initial_diagnosis: RuntimeDiagnosis
    final_diagnosis: RuntimeDiagnosis
    improved: bool
    stopped_reason: str = ""
    history: list[dict[str, object]] = field(default_factory=list)


def _bucket_changed(initial: RuntimeDiagnosis, final: RuntimeDiagnosis) -> bool:
    """Return True when the diagnosis bucket moved from repairable to ok/target_bug_candidate."""
    repairable = {"harness_defect", "oracle_too_strict", "instrumentation_blind"}
    accepted = {"ok", "target_bug_candidate"}
    return initial.bucket in repairable and final.bucket in accepted


def _error_text(result: SmokeResult, raw_log: str) -> str:
    """Return the best available compiler/runtime error text for triage."""
    if raw_log:
        return raw_log
    stderr = getattr(result, "stderr", "") or ""
    if stderr:
        return str(stderr)
    error = getattr(result, "error", "") or ""
    return str(error)


def run_smoke_repair_loop(
    bundle_dir: Path,
    *,
    repair_fn: Callable[[Path, SmokeResult, RuntimeDiagnosis, str], bool],
    verify_fn: Callable[[Path], SmokeResult],
    max_repairs: int = 2,
    raw_log_fn: Callable[[SmokeResult], str] | None = None,
    language: str = "c",
    lsp_client: Any | None = None,
    src_dir: Path | None = None,
) -> RepairLoopResult:
    """Run a closed-loop smoke-verify → diagnose → LLM-repair → re-verify cycle."""
    bundle_path = Path(bundle_dir)
    initial_result = verify_fn(bundle_path)
    initial_diagnosis = diagnose_smoke_result(initial_result)

    history: list[dict[str, object]] = []
    attempts = 0
    current_result = initial_result
    current_diagnosis = initial_diagnosis
    stopped_reason = ""
    seen_signatures: set[tuple[str, str]] = set()

    while current_diagnosis.needs_repair and attempts < max_repairs:
        raw_log = raw_log_fn(current_result) if raw_log_fn is not None else ""

        triage_category = "unknown"
        triage_symbol = ""
        triage_section = ""
        error_text = _error_text(current_result, raw_log)
        if error_text:
            triage = triage_compiler_stderr(error_text, language=language)
            triage_category = triage.category
            triage_symbol = triage.symbol
            if triage.category != "unknown" or triage.root_cause_excerpt:
                triage_summary = enrich_with_lsp_context(triage, lsp_client, src_dir)
                triage_section = f"--- compiler triage ---\n{triage_summary}"

        # Oscillation guard: detect a repeated meaningful triage signature and stop.
        guard_signature = (triage_category, triage_symbol)
        if triage_category != "unknown" or triage_symbol:
            if guard_signature in seen_signatures:
                stopped_reason = f"oscillation_detected:{triage_category}:{triage_symbol}"
                break
            seen_signatures.add(guard_signature)

        mutation_plan = build_coverage_mutation_plan(
            current_result,
            raw_log=raw_log,
            target_is_stateful=current_diagnosis.bucket == "target_bug_candidate",
        )
        repair_block = mutation_plan.prompt_block
        if repair_block:
            repair_block = f"{repair_block}\n\n--- runtime feedback ---\n{current_diagnosis.repair_prompt_block}"

        if triage_section:
            repair_block = f"{triage_section}\n\n{repair_block}" if repair_block else triage_section

        repaired = repair_fn(bundle_path, current_result, current_diagnosis, repair_block)
        if not repaired:
            stopped_reason = "repair_declined"
            break

        attempts += 1
        final_result = verify_fn(bundle_path)
        history.append(
            {
                "attempt": attempts,
                "status": final_result.status,
                "cov_edges": final_result.cov_edges,
                "execs": final_result.execs,
                "bucket": current_diagnosis.bucket,
                "repair_block": repair_block,
                "triage_category": triage_category,
                "triage_symbol": triage_symbol,
            }
        )
        current_result = final_result
        current_diagnosis = diagnose_smoke_result(current_result)

    if not stopped_reason:
        if current_diagnosis.needs_repair:
            stopped_reason = "max_repairs_reached"
        elif attempts == 0:
            stopped_reason = "no_repair_needed"
        else:
            stopped_reason = "repaired"

    improved = (
        (current_result.status == "passed_with_cov" and initial_result.status != "passed_with_cov")
        or current_result.cov_edges > initial_result.cov_edges
        or _bucket_changed(initial_diagnosis, current_diagnosis)
    )

    return RepairLoopResult(
        bundle_dir=str(bundle_path),
        attempts=attempts,
        initial_result=initial_result,
        final_result=current_result,
        initial_diagnosis=initial_diagnosis,
        final_diagnosis=current_diagnosis,
        improved=improved,
        stopped_reason=stopped_reason,
        history=history,
    )