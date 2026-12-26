"""Deterministic offline tests for FOX stochastic control (M494) and FishFuzz ranking (M495)."""

from __future__ import annotations

import copy
import math
from typing import Any

from fuzzer_llm.ingestion.directed_distance import compute_fishfuzz_target_scores
from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
    compute_fox_control_weight,
)
from fuzzer_llm.verification.campaign_controller import (
    TargetCampaignInput,
    compute_campaign_control_plan,
)


def _make_telemetry_state(**kwargs: Any) -> TargetTelemetryState:
    """Build a fully-populated ``TargetTelemetryState`` with sensible defaults."""
    defaults: dict[str, Any] = {
        "target_id": kwargs.get("target_id", "target"),
        "current_cores": 1,
        "execs_total": 1000,
        "execs_per_sec": 100.0,
        "cov_edges": 50,
        "recent_edge_gain": 5,
        "plateau_secs": 0.0,
        "crashes_found": 0,
        "static_roi_score": 1.0,
        "pulls": 1,
        "distance_progress": 0.0,
        "fishfuzz_score": 0.0,
    }
    defaults.update(kwargs)
    return TargetTelemetryState(**defaults)


def _make_campaign_input(**kwargs: Any) -> TargetCampaignInput:
    """Build a fully-populated ``TargetCampaignInput`` with sensible defaults."""
    defaults: dict[str, Any] = {
        "target_id": kwargs.get("target_id", "target"),
        "current_cores": 1,
        "execs_total": 1000,
        "execs_per_sec": 100.0,
        "cov_edges": 50,
        "recent_edge_gain": 5,
        "plateau_secs": 0.0,
        "crashes_found": 0,
        "static_roi_score": 1.0,
        "pulls": 1,
        "distance_progress": 0.0,
        "fishfuzz_score": 0.0,
        "corpus_size": 20,
    }
    defaults.update(kwargs)
    return TargetCampaignInput(**defaults)


def _collect_rows(node: Any) -> list[dict[str, Any]]:
    """Recursively collect every dict that carries a ``target_id`` key."""
    rows: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if "target_id" in node:
            rows.append(node)
        for value in node.values():
            rows.extend(_collect_rows(value))
    elif isinstance(node, list | tuple):
        for item in node:
            rows.extend(_collect_rows(item))
    return rows


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _extract_cores(row: dict[str, Any]) -> int | None:
    """Pull a final core count out of an allocation/action row."""
    for key, value in row.items():
        if "core" in key and _is_int(value) and not key.startswith(("from", "prev")):
            return int(value)
    params = row.get("params")
    if isinstance(params, dict) and _is_int(params.get("to_cores")):
        return int(params["to_cores"])
    return None


def _cores_by_target(report: Any) -> dict[str, int]:
    """Extract ``target_id -> cores`` from a schedule or campaign report."""
    mapping = getattr(report, "core_allocations", None)
    if isinstance(mapping, dict) and mapping and all(_is_int(v) for v in mapping.values()):
        return {str(k): int(v) for k, v in mapping.items()}

    result: dict[str, int] = {}
    for row in _collect_rows(report.to_dict()):
        target_id = row.get("target_id")
        cores = _extract_cores(row)
        if target_id is not None and cores is not None:
            result[str(target_id)] = cores
    assert result, "report contains no per-target core allocations"
    return result


def test_fishfuzz_multi_target_scores_prioritize_shared_closer_entry() -> None:
    call_edges = [
        ("entry_shared", "sink_a"),
        ("entry_shared", "sink_b"),
        ("entry_single", "mid"),
        ("mid", "sink_a"),
    ]
    target_ids = {"sink_a", "sink_b"}

    edges_before = copy.deepcopy(call_edges)
    targets_before = set(target_ids)

    scores = compute_fishfuzz_target_scores(call_edges, target_ids)

    # Inputs must not be mutated.
    assert call_edges == edges_before
    assert target_ids == targets_before

    assert "entry_shared" in scores
    assert "entry_single" in scores
    assert scores["entry_shared"] > scores["entry_single"]

    for entry in ("entry_shared", "entry_single"):
        value = scores[entry]
        assert isinstance(value, float)
        assert math.isfinite(value)
        assert value > 0.0


def test_fox_control_weight_monotonic_and_plateau_decays() -> None:
    higher_progress = compute_fox_control_weight(
        distance_progress=2.0, plateau_secs=0.0, fishfuzz_score=1.5
    )
    lower_progress = compute_fox_control_weight(
        distance_progress=0.5, plateau_secs=0.0, fishfuzz_score=1.5
    )
    assert higher_progress > lower_progress

    w_fresh = compute_fox_control_weight(
        distance_progress=2.0, plateau_secs=0.0, fishfuzz_score=1.5
    )
    w_mid = compute_fox_control_weight(
        distance_progress=2.0, plateau_secs=120.0, fishfuzz_score=1.5
    )
    w_long = compute_fox_control_weight(
        distance_progress=2.0, plateau_secs=1200.0, fishfuzz_score=1.5
    )
    assert w_fresh > w_mid
    assert w_mid >= w_long

    bad_inputs = [
        (math.nan, 0.0, 0.0),
        (2.0, math.nan, 1.0),
        (2.0, 0.0, math.nan),
        (-1.0, -5.0, -2.0),
        (math.inf, 0.0, 0.0),
    ]
    for distance, plateau, score in bad_inputs:
        weight = compute_fox_control_weight(
            distance_progress=distance,
            plateau_secs=plateau,
            fishfuzz_score=score,
        )
        assert math.isfinite(weight)
        assert weight >= 0.0


def test_bandit_allocates_more_cores_to_fox_directed_target() -> None:
    shared = {
        "cov_edges": 10,
        "crashes_found": 1,
        "pulls": 10,
        "plateau_secs": 0.0,
    }
    target_a = _make_telemetry_state(
        target_id="target_a",
        distance_progress=3.0,
        fishfuzz_score=2.0,
        **shared,
    )
    target_b = _make_telemetry_state(
        target_id="target_b",
        distance_progress=0.0,
        fishfuzz_score=0.0,
        **shared,
    )

    report = allocate_bandit_cores([target_a, target_b], total_cores=16)
    cores = _cores_by_target(report)

    assert set(cores) == {"target_a", "target_b"}
    assert cores["target_a"] > cores["target_b"]
    assert sum(cores.values()) == 16


def test_campaign_controller_accepts_fox_fishfuzz_fields() -> None:
    targets = [
        _make_campaign_input(
            target_id="target_a",
            distance_progress=3.0,
            fishfuzz_score=2.0,
            cov_edges=10,
            crashes_found=1,
            pulls=4,
            plateau_secs=0.0,
        ),
        _make_campaign_input(
            target_id="target_b",
            distance_progress=0.0,
            fishfuzz_score=0.0,
            cov_edges=10,
            crashes_found=1,
            pulls=4,
            plateau_secs=0.0,
        ),
    ]

    plan = compute_campaign_control_plan(targets, total_cores=6)

    cores = _cores_by_target(plan)
    assert set(cores) == {"target_a", "target_b"}
    for value in cores.values():
        assert _is_int(value)
        assert value >= 0
    assert sum(cores.values()) == 6

    assert isinstance(plan.actions, list)
    assert len(plan.actions) >= 1
    known_targets = {"target_a", "target_b"}
    for action in plan.actions:
        assert action.target_id in known_targets