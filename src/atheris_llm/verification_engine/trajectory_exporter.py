"""Stage 6 trajectory export: quality grading, bundles, and run metadata index."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from atheris_llm.intermediate_representation.harness_ast_validator import (
    ASTValidationResult,
)
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.target_ingestion.dspy_target_router import TargetTriageDecision
from atheris_llm.target_ingestion.target_discovery import TargetCandidate
from atheris_llm.verification_engine.fuzz_runner import FuzzRunResult
from atheris_llm.verification_engine.preflight_gate import PreflightResult
from atheris_llm.verification_engine.repair_loop import RepairLoopResult


def grade_quality_tier(
    preflight: PreflightResult,
    fuzz_result: FuzzRunResult | None,
    spec: AtherisHarnessSpec,
    ast_validation: ASTValidationResult,
) -> tuple[str, list[str]]:
    """Deterministic quality-tier grading for a verified fuzz candidate."""
    reasons: list[str] = []

    # REJECTED rules.
    if not preflight.passed and preflight.classification == "HARNESS_DEFECT":
        reasons.append("preflight failed with HARNESS_DEFECT classification")
    if not ast_validation.is_valid:
        reasons.append("AST validation failed")
    if fuzz_result is not None and fuzz_result.has_harness_bug:
        reasons.append("bounded fuzz replay found a harness bug")
    if reasons:
        return "REJECTED", reasons

    # GOLD rules.
    if (
        (preflight.passed or preflight.classification == "TARGET_BUG")
        and fuzz_result is not None
        and (fuzz_result.completed or fuzz_result.has_target_bug)
        and (
            fuzz_result.cov_edges > 0
            or preflight.cov_edges > 0
            or fuzz_result.has_target_bug
        )
        and len(ast_validation.fdp_calls) >= 1
        and (
            len(spec.invariants) >= 1
            or fuzz_result.has_target_bug
            or preflight.classification == "TARGET_BUG"
        )
    ):
        reasons.append("preflight clean or target-bug classification")
        reasons.append("bounded fuzz completed or found a target bug")
        reasons.append("coverage or target bug evidence present")
        reasons.append("at least one FDP call validated")
        reasons.append("invariants or target-bug evidence present")
        return "GOLD", reasons

    # SILVER rules.
    if (
        preflight.passed
        and fuzz_result is not None
        and fuzz_result.runs > 0
        and (fuzz_result.cov_edges > 0 or preflight.cov_edges > 0)
        and len(ast_validation.fdp_calls) >= 1
    ):
        reasons.append("preflight passed")
        reasons.append("bounded fuzz made progress with coverage")
        reasons.append("at least one FDP call validated")
        return "SILVER", reasons

    # BRONZE fallback.
    reasons.append("did not meet GOLD or SILVER criteria (no coverage or fuzz progress)")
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
    fuzz_result: FuzzRunResult | None,
    cost_summary: dict[str, Any],
    duration_s: float,
) -> Path:
    """Write the per-target trajectory bundle under ``target_dir/metadata``."""
    metadata_dir = target_dir / "metadata"
    metadata_dir.mkdir(parents=True, exist_ok=True)

    # Preflight evidence comes from the repair loop when present; without it we
    # grade against a non-passing placeholder so the tier degrades to BRONZE.
    preflight = (
        repair_result.final_preflight
        if repair_result is not None
        else PreflightResult(passed=False, classification="CLEAN", exit_code=-1)
    )
    tier, reasons = grade_quality_tier(preflight, fuzz_result, spec, ast_validation)

    payload: dict[str, Any] = {
        "target_id": candidate.target_id,
        "slug": candidate.slug,
        "quality_tier": tier,
        "tier_reasons": reasons,
        "candidate": candidate.model_dump(mode="json"),
        "triage": _dump(triage),
        "spec": _dump(spec),
        "ast_validation": _dump(ast_validation),
        "repair_result": _dump(repair_result),
        "fuzz_result": _dump(fuzz_result),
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