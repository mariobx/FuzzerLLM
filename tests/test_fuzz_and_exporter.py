"""Tests for Stage 6 fuzz runner, trajectory exporter grading/index, and event bus."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from atheris_llm.intermediate_representation.harness_ast_validator import (
    ASTValidationResult,
)
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.pipeline_events import PipelineEventBus
from atheris_llm.verification_engine.fuzz_runner import run_bounded_fuzz
from atheris_llm.verification_engine.preflight_gate import PreflightResult
from atheris_llm.verification_engine.trajectory_exporter import (
    grade_quality_tier,
    update_run_metadata_index,
)

CLEAN_TARGET = (
    "def parse(data: bytes) -> int:\n"
    "    total = 0\n"
    "    for b in data:\n"
    "        total = (total + b) % 251\n"
    "    return total\n"
)

BUGGY_TARGET = (
    "def parse(data: bytes) -> int:\n"
    "    if len(data) > 0:\n"
    "        raise AssertionError('planted target bug')\n"
    "    return 0\n"
)

_CLEAN_HARNESS_BODY = '''\
import sys
import atheris

with atheris.instrument_imports():
    import target


def TestOneInput(data: bytes) -> None:
    target.parse(data)


atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
atheris.Fuzz()
'''

CLEAN_HARNESS = _CLEAN_HARNESS_BODY
BUGGY_HARNESS = _CLEAN_HARNESS_BODY


def _write_synthetic_target(root: Path, harness_src: str, target_src: str | None) -> Path:
    """Create a synthetic target layout; return the harness path."""
    root.mkdir(parents=True, exist_ok=True)
    if target_src is not None:
        (root / "target.py").write_text(target_src, encoding="utf-8")
    harness_path = root / "harness.py"
    harness_path.write_text(harness_src, encoding="utf-8")
    return harness_path


def test_live_bounded_fuzz_on_clean_target(tmp_path: Path) -> None:
    """A clean synthetic target fuzzes live, completes, and parses stats."""
    source_root = tmp_path / "clean_target"
    harness_path = _write_synthetic_target(source_root, CLEAN_HARNESS, CLEAN_TARGET)
    target_file = source_root / "target.py"
    crashes_dir = tmp_path / "clean_target" / "crashes"

    result = run_bounded_fuzz(
        harness_path,
        source_root,
        target_file,
        crashes_dir,
        max_total_time=3,
        max_runs=100,
        python_executable=sys.executable,
    )

    assert result.completed
    assert not result.timed_out
    assert result.exit_code == 0
    assert result.runs > 0
    assert result.cov_edges > 0
    assert not result.has_target_bug
    assert not result.has_harness_bug
    assert result.crashes == []
    assert (crashes_dir / "triage_report.json").exists()


def test_live_crash_discovery_and_replay_with_planted_bug(tmp_path: Path) -> None:
    """A planted AssertionError is discovered, replayed, and triaged as TARGET_BUG."""
    source_root = tmp_path / "buggy_target"
    harness_path = _write_synthetic_target(source_root, BUGGY_HARNESS, BUGGY_TARGET)
    target_file = source_root / "target.py"
    crashes_dir = source_root / "crashes"

    result = run_bounded_fuzz(
        harness_path,
        source_root,
        target_file,
        crashes_dir,
        max_total_time=3,
        python_executable=sys.executable,
    )

    assert result.has_target_bug is True
    assert result.has_harness_bug is False
    assert len(result.crashes) >= 1
    crash = result.crashes[0]
    assert crash.classification == "TARGET_BUG"
    assert crash.reproduced

    report_path = crashes_dir / "triage_report.json"
    assert report_path.exists()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["has_target_bug"] is True
    assert report["has_harness_bug"] is False
    assert len(report["crashes"]) >= 1
    assert report["crashes"][0]["classification"] == "TARGET_BUG"
    assert any(
        entry["classification"] == "TARGET_BUG"
        and "AssertionError"
        in (
            str(entry.get("exception_type", ""))
            + str(entry.get("traceback_excerpt", ""))
        )
        for entry in report["crashes"]
    )


def _grade(
    *,
    passed: bool = True,
    classification: str = "CLEAN",
    preflight_cov: int = 0,
    fuzz: object | None = None,
    ast_valid: bool = True,
    fdp_calls: list[str] | None = None,
    invariants: list[str] | None = None,
) -> tuple[str, list[str]]:
    preflight = PreflightResult.model_construct(
        passed=passed,
        classification=classification,
        cov_edges=preflight_cov,
        exit_code=0 if passed else 1,
    )
    ast_validation = ASTValidationResult.model_construct(
        is_valid=ast_valid,
        fdp_calls=fdp_calls if fdp_calls is not None else ["atheris.instrument"],
    )
    spec = AtherisHarnessSpec.model_construct(
        invariants=invariants if invariants is not None else ["len(data) <= 8"]
    )
    return grade_quality_tier(preflight, fuzz, spec, ast_validation)


def _fuzz_result(**overrides: object) -> object:
    from atheris_llm.verification_engine.fuzz_runner import FuzzRunResult

    defaults = {
        "completed": True,
        "exit_code": 0,
        "runs": 100,
        "cov_edges": 5,
        "has_target_bug": False,
        "has_harness_bug": False,
    }
    defaults.update(overrides)
    return FuzzRunResult(**defaults)


def test_grade_quality_tier_gold() -> None:
    tier, reasons = _grade(fuzz=_fuzz_result())
    assert tier == "GOLD"
    assert reasons


def test_grade_quality_tier_silver() -> None:
    # No invariants and no target bug: GOLD fails but SILVER conditions hold.
    tier, reasons = _grade(fuzz=_fuzz_result(), invariants=[])
    assert tier == "SILVER"
    assert reasons


def test_grade_quality_tier_rejected() -> None:
    tier, reasons = _grade(ast_valid=False, fuzz=_fuzz_result())
    assert tier == "REJECTED"
    assert any("AST validation failed" in r for r in reasons)

    tier2, _ = _grade(
        passed=False,
        classification="HARNESS_DEFECT",
        fuzz=_fuzz_result(has_harness_bug=True),
    )
    assert tier2 == "REJECTED"


def test_grade_quality_tier_bronze() -> None:
    # No fuzz result at all -> cannot reach GOLD/SILVER.
    tier, reasons = _grade()
    assert tier == "BRONZE"
    assert reasons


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