from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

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
    history: list[dict[str, object]] = field(default_factory=list)


def _bucket_changed(initial: RuntimeDiagnosis, final: RuntimeDiagnosis) -> bool:
    """Return True when the diagnosis bucket moved from repairable to ok/target_bug_candidate."""
    repairable = {"harness_defect", "oracle_too_strict", "instrumentation_blind"}
    accepted = {"ok", "target_bug_candidate"}
    return initial.bucket in repairable and final.bucket in accepted


def run_smoke_repair_loop(
    bundle_dir: Path,
    *,
    repair_fn: Callable[[Path, SmokeResult, RuntimeDiagnosis, str], bool],
    verify_fn: Callable[[Path], SmokeResult],
    max_repairs: int = 2,
    raw_log_fn: Callable[[SmokeResult], str] | None = None,
) -> RepairLoopResult:
    """Run a closed-loop smoke-verify → diagnose → LLM-repair → re-verify cycle."""
    bundle_path = Path(bundle_dir)
    initial_result = verify_fn(bundle_path)
    initial_diagnosis = diagnose_smoke_result(initial_result)

    history: list[dict[str, object]] = []
    attempts = 0
    current_result = initial_result
    current_diagnosis = initial_diagnosis

    while current_diagnosis.needs_repair and attempts < max_repairs:
        raw_log = raw_log_fn(current_result) if raw_log_fn is not None else ""
        mutation_plan = build_coverage_mutation_plan(
            current_result,
            raw_log=raw_log,
            target_is_stateful=current_diagnosis.bucket == "target_bug_candidate",
        )
        repair_block = mutation_plan.prompt_block
        if repair_block:
            repair_block = f"{repair_block}\n\n--- runtime feedback ---\n{current_diagnosis.repair_prompt_block}"

        repaired = repair_fn(bundle_path, current_result, current_diagnosis, repair_block)
        if not repaired:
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
            }
        )
        current_result = final_result
        current_diagnosis = diagnose_smoke_result(current_result)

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
        history=history,
    )
