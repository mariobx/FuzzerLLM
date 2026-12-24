"""Stage 6 trajectory export: quality grading, bundles, and run metadata index."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from fuzzer_llm.intermediate_representation.harness_ast_validator import (
    ASTValidationResult,
)
from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.target_ingestion.dspy_target_router import TargetTriageDecision
from fuzzer_llm.target_ingestion.target_discovery import TargetCandidate
from fuzzer_llm.verification_engine.repair_loop import RepairLoopResult


def grade_quality_tier(
    spec: AtherisHarnessSpec,
    ast_validation: ASTValidationResult,
    repair_result: RepairLoopResult | None = None,
    *,
    static_status: str | None = None,
) -> tuple[str, list[str]]:
    """Deterministic quality-tier grading for a verified fuzz candidate."""
    reasons: list[str] = []

    if static_status is not None:
        status = static_status
    elif repair_result is not None:
        status = repair_result.final_status
    else:
        status = "CLEAN" if ast_validation.is_valid else "UNVERIFIED"

    # REJECTED rules.
    if not ast_validation.is_valid:
        reasons.append("AST validation failed")
    if not ast_validation.calls_target:
        reasons.append("harness does not call the target function")
    if status == "HARNESS_DEFECT":
        reasons.append("static status is HARNESS_DEFECT")
    if reasons:
        return "REJECTED", reasons

    # GOLD rules.
    if (
        status == "CLEAN"
        and len(spec.seed_inputs) >= 1
        and (
            ast_validation.has_assertions
            or len(spec.invariants) >= 1
            or len(ast_validation.fdp_calls) >= 1
        )
        and (repair_result is None or len(repair_result.attempts) <= 1)
    ):
        reasons.append("AST valid and calls target")
        reasons.append("static status CLEAN")
        reasons.append("at least one seed input")
        reasons.append("assertions, invariants, or FDP calls present")
        reasons.append("repair attempts within budget")
        return "GOLD", reasons

    # SILVER rules.
    if status == "CLEAN":
        reasons.append("AST valid and calls target")
        reasons.append("static status CLEAN")
        return "SILVER", reasons

    # BRONZE fallback.
    reasons.append(
        f"valid harness with status {status!r} did not meet GOLD or SILVER criteria"
    )
    return "BRONZE", reasons


def _dump(value: BaseModel | None) -> dict[str, Any] | None:
    if value is None:
        return None
    return value.model_dump(mode="json")


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_trajectory_bundle(
    target_dir: Path,
    candidate: TargetCandidate,
    triage: TargetTriageDecision,
    spec: AtherisHarnessSpec,
    ast_validation: ASTValidationResult,
    repair_result: RepairLoopResult | None,
    cost_summary: dict[str, Any],
    duration_s: float,
) -> Path:
    """Write the per-target trajectory bundle under ``target_dir/metadata``."""
    metadata_dir = target_dir / "metadata"
    metadata_dir.mkdir(parents=True, exist_ok=True)

    if repair_result is not None:
        static_status = repair_result.final_status
        repair_attempts = len(repair_result.attempts)
        cycles_detected = repair_result.cycles_detected
    else:
        static_status = "CLEAN" if ast_validation.is_valid else "UNVERIFIED"
        repair_attempts = 0
        cycles_detected = 0

    tier, reasons = grade_quality_tier(
        spec, ast_validation, repair_result, static_status=static_status
    )

    payload: dict[str, Any] = {
        "target_id": candidate.target_id,
        "slug": candidate.slug,
        "quality_tier": tier,
        "tier_reasons": reasons,
        "static_status": static_status,
        "repair_attempts": repair_attempts,
        "cycles_detected": cycles_detected,
        "candidate": candidate.model_dump(mode="json"),
        "triage": _dump(triage),
        "spec": _dump(spec),
        "ast_validation": _dump(ast_validation),
        "repair_result": _dump(repair_result),
        "cost_summary": cost_summary,
        "duration_seconds": duration_s,
    }
    bundle_path = metadata_dir / f"{candidate.slug}_trajectory.json"
    _write_json_atomic(bundle_path, payload)
    return bundle_path


def update_run_metadata_index(
    run_root_dir: Path,
    *,
    accepted_entry: dict[str, Any] | None = None,
    filtered_entry: dict[str, Any] | None = None,
) -> Path:
    """Upsert accepted/filtered target entries into the run-level metadata index."""
    run_root_dir.mkdir(parents=True, exist_ok=True)
    index_path = run_root_dir / "metadata_index.json"

    index: dict[str, Any] = {"runs": [], "filtered_targets": []}
    if index_path.exists():
        with open(index_path, encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            index = loaded
    runs = index.setdefault("runs", [])
    filtered = index.setdefault("filtered_targets", [])

    if accepted_entry is not None:
        _upsert_by_target_id(runs, accepted_entry)
    if filtered_entry is not None:
        _upsert_by_target_id(filtered, filtered_entry)

    _write_json_atomic(index_path, index)
    return index_path


def _upsert_by_target_id(collection: list[Any], entry: dict[str, Any]) -> None:
    """Replace an existing entry with the same ``target_id``, else append."""
    target_id = entry.get("target_id")
    for idx, existing in enumerate(collection):
        if isinstance(existing, dict) and existing.get("target_id") == target_id:
            collection[idx] = entry
            return
    collection.append(entry)