"""Tests for trajectory exporter grading/index and event bus."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.intermediate_representation.harness_ast_validator import (
    ASTValidationResult,
)
from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec, SeedInputSpec
from fuzzer_llm.pipeline_events import PipelineEventBus
from fuzzer_llm.verification_engine.trajectory_exporter import (
    grade_quality_tier,
    update_run_metadata_index,
)


def _make_spec(
    *,
    invariants: list[str] | None = None,
    seed_inputs: list[SeedInputSpec] | None = None,
) -> AtherisHarnessSpec:
    return AtherisHarnessSpec(
        target_id="mod:parse",
        target_import_module="mod",
        target_callable="parse",
        invariants=invariants if invariants is not None else ["len(data) <= 8"],
        seed_inputs=(
            seed_inputs
            if seed_inputs is not None
            else [SeedInputSpec(name="s1", content_utf8="seed")]
        ),
    )


def _make_ast_validation(
    *,
    is_valid: bool = True,
    calls_target: bool = True,
    has_assertions: bool = True,
    fdp_calls: list[str] | None = None,
) -> ASTValidationResult:
    return ASTValidationResult(
        is_valid=is_valid,
        calls_target=calls_target,
        has_assertions=has_assertions,
        fdp_calls=fdp_calls if fdp_calls is not None else ["atheris.instrument"],
    )


def test_grade_quality_tier_gold() -> None:
    # Valid, calls_target, CLEAN, non-empty seeds, and assertions/invariants/fdp.
    tier, reasons = grade_quality_tier(
        _make_spec(),
        _make_ast_validation(),
        static_status="CLEAN",
    )
    assert tier == "GOLD"
    assert reasons


def test_grade_quality_tier_silver() -> None:
    # CLEAN run missing seed inputs cannot reach GOLD.
    tier, reasons = grade_quality_tier(
        _make_spec(seed_inputs=[]),
        _make_ast_validation(),
        static_status="CLEAN",
    )
    assert tier == "SILVER"
    assert reasons


def test_grade_quality_tier_bronze() -> None:
    # UNVERIFIED static status cannot reach GOLD/SILVER.
    tier, reasons = grade_quality_tier(
        _make_spec(),
        _make_ast_validation(),
        static_status="UNVERIFIED",
    )
    assert tier == "BRONZE"
    assert reasons


def test_grade_quality_tier_rejected() -> None:
    # is_valid=False -> REJECTED.
    tier, reasons = grade_quality_tier(
        _make_spec(),
        _make_ast_validation(is_valid=False),
        static_status="CLEAN",
    )
    assert tier == "REJECTED"
    assert reasons

    # calls_target=False -> REJECTED.
    tier2, _ = grade_quality_tier(
        _make_spec(),
        _make_ast_validation(calls_target=False),
        static_status="CLEAN",
    )
    assert tier2 == "REJECTED"

    # HARNESS_DEFECT static status -> REJECTED.
    tier3, _ = grade_quality_tier(
        _make_spec(),
        _make_ast_validation(),
        static_status="HARNESS_DEFECT",
    )
    assert tier3 == "REJECTED"


def test_update_run_metadata_index_atomic_upsert(tmp_path: Path) -> None:
    run_root = tmp_path / "run_root"

    # First upsert: accepted entry appended.
    index_path = update_run_metadata_index(
        run_root,
        accepted_entry={"target_id": "t1", "tier": "GOLD"},
    )
    assert index_path == run_root / "metadata_index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    assert index["runs"] == [{"target_id": "t1", "tier": "GOLD"}]
    assert index["filtered_targets"] == []

    # Second upsert: same target_id replaces in place; new filtered entry appended.
    index_path = update_run_metadata_index(
        run_root,
        accepted_entry={"target_id": "t1", "tier": "SILVER"},
        filtered_entry={"target_id": "t2", "reason": "no_grammar"},
    )
    index = json.loads(index_path.read_text(encoding="utf-8"))
    assert index["runs"] == [{"target_id": "t1", "tier": "SILVER"}]
    assert index["filtered_targets"] == [{"target_id": "t2", "reason": "no_grammar"}]

    # No temp files left behind (atomic replace cleaned up).
    leftovers = [p for p in run_root.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_event_bus_reset_jsonl_and_tab_summaries(tmp_path: Path) -> None:
    bus = PipelineEventBus()
    jsonl_path = tmp_path / "events.jsonl"

    # Target A: emit events, then switch targets.
    bus.begin_target("t1", "slug-a", events_jsonl_path=jsonl_path)
    bus.emit("stage_started", stage="preflight")
    bus.emit("stage_finished", stage="preflight", payload={"ok": True})
    assert len(bus.get_active_events()) == 2

    # begin_target resets active events in O(1) between targets.
    bus.begin_target("t2", "slug-b", events_jsonl_path=jsonl_path)
    assert bus.get_active_events() == []
    bus.emit("target_started", stage="ingest")
    assert len(bus.get_active_events()) == 1

    # JSONL persistence: every emitted event is on disk as one JSON line.
    lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    events = [json.loads(line) for line in lines]
    assert [e["event_type"] for e in events] == [
        "stage_started",
        "stage_finished",
        "target_started",
    ]
    assert events[1]["payload"] == {"ok": True}
    assert events[2]["target_id"] == ""  # emit() defaults; begin_target sets context

    # Compact tab summaries keyed by target_id (upsert, not append).
    bus.record_tab_summary({"target_id": "t1", "tier": "GOLD", "crashes": 0})
    bus.record_tab_summary({"target_id": "t2", "tier": "BRONZE", "crashes": 1})
    bus.record_tab_summary({"target_id": "t1", "tier": "SILVER", "crashes": 0})
    summaries = bus.get_tab_summaries()
    assert len(summaries) == 2
    assert summaries[0]["tier"] == "SILVER"

    # Filtered targets retained as compact dicts.
    bus.record_filtered_target({"target_id": "t3", "reason": "duplicate"})
    assert bus.get_filtered_targets() == [{"target_id": "t3", "reason": "duplicate"}]

    # Full reset clears everything in RAM.
    bus.reset()
    assert bus.get_active_events() == []
    assert bus.get_tab_summaries() == []
    assert bus.get_filtered_targets() == []
    # JSONL on disk is untouched by reset.
    assert len(jsonl_path.read_text(encoding="utf-8").splitlines()) == 3
