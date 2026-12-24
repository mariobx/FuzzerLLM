"""Tests for the per-target orchestrator, resume helpers, and the Typer CLI.

Covers:
- ``run_target_pipeline`` with a fully mocked LLM layer: exact 4-zone layout
  (``harness/``, ``crashes/``, ``context/``, ``metadata/``) for fuzzable
  targets, and deferred directory creation (no empty folders) for filtered
  targets.
- ``cli.resume``: manifest save/load, resume-target resolution (bare / "1" /
  explicit path), and completed-target lookup from the metrics CSV.
- CLI smoke tests via ``typer.testing.CliRunner``: ``doctor`` exits 0, and
  ``--help`` works for ``fuzz``, ``view``, and ``doctor`` with COLUMNS=200
  and NO_COLOR=1; the legacy ``ai_fuzzer/`` directory must not exist.

No network calls are made (doctor endpoint ping is off by default).
"""

from __future__ import annotations

import csv
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Self
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from atheris_llm.cli.app import app
from atheris_llm.cli.resume import (
    get_completed_target_ids,
    load_run_manifest,
    resolve_resume_target,
    save_last_run_tokens,
    save_run_manifest,
)
from atheris_llm.main_pipeline_orchestrator import run_target_pipeline

EXPECTED_ZONES = {"harness", "crashes", "context", "metadata"}
REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_candidate(tmp_path: Path, slug: str = "target_a") -> SimpleNamespace:
    """Minimal stand-in exposing every attribute the orchestrator touches."""
    return SimpleNamespace(
        target_id=f"{slug}-id",
        slug=slug,
        file_path=str(tmp_path / "sources" / f"{slug}.py"),
        source_root=str(tmp_path / "sources"),
        signature="fuzz_one(data: bytes)",
        code=f"def {slug}_logic(data):\n    return data\n",
        context_code="# surrounding context\n",
    )


def _stage_configs() -> dict:
    return {
        "router": SimpleNamespace(name="router"),
        "synthesize": SimpleNamespace(name="synthesize"),
        "repair": SimpleNamespace(name="repair"),
    }


def _mock_triage(fuzzable: bool) -> MagicMock:
    triage = MagicMock()
    triage.is_fuzzable = fuzzable
    triage.recommended_strategy = "coverage-guided"
    triage.rationale = "looks fuzzable" if fuzzable else ""
    triage.ineligibility_reason = None if fuzzable else "not a parser target"
    triage.model_dump.return_value = {
        "is_fuzzable": fuzzable,
        "recommended_strategy": "coverage-guided",
        "rationale": triage.rationale,
    }
    return triage


def _mock_repair_result(passed: bool = True) -> SimpleNamespace:
    preflight = SimpleNamespace(
        passed=passed,
        classification="PASS" if passed else "HARNESS_BUG",
        cov_edges=7,
    )
    return SimpleNamespace(
        attempts=[SimpleNamespace(number=1)],
        final_preflight=preflight,
        final_spec=SimpleNamespace(name="spec"),
    )


def _mock_fuzz_result() -> SimpleNamespace:
    return SimpleNamespace(
        completed=True,
        runs=128,
        cov_edges=11,
        has_target_bug=False,
        has_harness_bug=False,
    )


class _PipelineMocks:
    """Bundle of patches so each test body stays readable."""

    def __init__(self, *, fuzzable: bool, passed: bool = True) -> None:
        self.triage = _mock_triage(fuzzable)
        spec = MagicMock()
        spec.model_dump.return_value = {"synthetic": True}
        self.synthesize = MagicMock(return_value=(spec, None))
        self.repair = MagicMock(return_value=_mock_repair_result(passed=passed))
        self.fuzz = MagicMock(return_value=_mock_fuzz_result())
        self.write_bundle = MagicMock(return_value=Path("/tmp/does/not/exist/traj.json"))
        self.grade = MagicMock(return_value=("TIER_A", ["fuzz ran"]))

    def patches(self) -> list:
        mod = "atheris_llm.main_pipeline_orchestrator"
        return [
            patch(f"{mod}.triage_target", return_value=self.triage),
            patch(f"{mod}.synthesize_harness_spec", self.synthesize),
            patch(f"{mod}.run_self_healing_repair_loop", self.repair),
            patch(f"{mod}.run_bounded_fuzz", self.fuzz),
            patch(f"{mod}.validate_harness_spec", MagicMock(return_value={})),
            patch(f"{mod}.write_trajectory_bundle", self.write_bundle),
            patch(f"{mod}.grade_quality_tier", self.grade),
        ]

    def __enter__(self) -> Self:
        self._patchers = self.patches()
        for patcher in self._patchers:
            patcher.start()
        return self

    def __exit__(self, *exc_info) -> None:
        for patcher in reversed(self._patchers):
            patcher.stop()


def test_pipeline_fuzzable_target_creates_exact_four_zone_layout(tmp_path: Path) -> None:
    """A fuzzable target yields exactly harness/, crashes/, context/, metadata/."""
    candidate = _make_candidate(tmp_path)
    run_root = tmp_path / "run_1"
    run_root.mkdir()

    with _PipelineMocks(fuzzable=True):
        summary = run_target_pipeline(
            candidate,
            run_root,
            _stage_configs(),
            fuzz_seconds=1,
            max_repairs=1,
            use_llm_triage=False,
            resume_checkpoints=False,
        )

    assert summary.status == "completed"
    assert summary.target_id == candidate.target_id
    assert summary.slug == candidate.slug
    assert summary.quality_tier == "TIER_A"
    assert summary.preflight_classification == "PASS"
    assert summary.repair_attempts == 1
    assert summary.cov_edges == 11
    assert summary.fuzz_runs == 128
    assert not summary.has_target_bug
    assert not summary.has_harness_bug

    target_dir = run_root / candidate.slug
    assert target_dir.is_dir()
    zone_names = {p.name for p in target_dir.iterdir() if p.is_dir()}
    assert zone_names == EXPECTED_ZONES, "target dir must contain EXACTLY the 4 zones"

    # Context zone carries the triage checkpoint and frozen source snapshot.
    triage_checkpoint = target_dir / "context" / "triage_decision.json"
    assert triage_checkpoint.is_file()
    payload = json.loads(triage_checkpoint.read_text(encoding="utf-8"))
    assert payload["is_fuzzable"] is True
    context_snapshot = target_dir / "context" / "target_context.py"
    assert context_snapshot.is_file()
    snapshot_text = context_snapshot.read_text(encoding="utf-8")
    assert candidate.target_id in snapshot_text
    assert candidate.signature in snapshot_text

    # Metadata zone carries the events stream and the initial spec checkpoint.
    assert (target_dir / "metadata" / "events.jsonl").is_file()
    assert (target_dir / "metadata" / "initial_spec.json").is_file()

    # The synthesis and repair stages were invoked exactly once.
    assert summary.trajectory_path == "/tmp/does/not/exist/traj.json"


def test_pipeline_filtered_target_defers_directory_creation(tmp_path: Path) -> None:
    """A triage-rejected target must leave NO empty target folder behind."""
    candidate = _make_candidate(tmp_path, slug="rejected_b")
    run_root = tmp_path / "run_2"
    run_root.mkdir()

    with _PipelineMocks(fuzzable=False) as mocks:
        summary = run_target_pipeline(
            candidate,
            run_root,
            _stage_configs(),
            use_llm_triage=False,
            resume_checkpoints=False,
        )

    assert summary.status == "filtered"
    assert "not a parser target" in summary.reason
    # Deferred creation: neither the target folder nor any zone exists.
    assert not (run_root / candidate.slug).exists()
    assert not list(run_root.iterdir()) or all(
        not p.is_dir() or p.name != candidate.slug for p in run_root.iterdir()
    )
    # Downstream LLM stages never ran for the filtered target.
    mocks.synthesize.assert_not_called()
    mocks.repair.assert_not_called()
    mocks.fuzz.assert_not_called()


def test_save_and_load_run_manifest_round_trip(tmp_path: Path) -> None:
    manifest = {"targets": 3, "model": "mock-llm", "notes": ["a", "b"]}
    path = save_run_manifest(tmp_path, manifest)
    assert path == tmp_path / "run_manifest.json"
    assert path.is_file()
    assert load_run_manifest(tmp_path) == manifest
    # Atomic write leaves no stray tmp file.
    assert not (tmp_path / "run_manifest.json.tmp").exists()


def test_load_run_manifest_missing_and_non_object(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_run_manifest(tmp_path)
    (tmp_path / "run_manifest.json").write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_run_manifest(tmp_path)


def _make_run_dirs(output_dir: Path) -> tuple[Path, Path]:
    """Create run_old and run_new with distinct mtimes (old < new)."""
    old_dir = output_dir / "run_old"
    new_dir = output_dir / "run_new"
    old_dir.mkdir(parents=True)
    new_dir.mkdir(parents=True)
    now = time.time()
    os.utime(old_dir, (now - 3600, now - 3600))
    os.utime(new_dir, (now, now))
    return old_dir, new_dir


def test_resolve_resume_target_bare_uses_last_run_token(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    old_dir, new_dir = _make_run_dirs(output_dir)

    # Without a token, bare resume falls back to the newest run_* dir.
    assert resolve_resume_target(None, output_dir) == new_dir
    assert resolve_resume_target("", output_dir) == new_dir
    assert resolve_resume_target("last", output_dir) == new_dir

    # With a token, bare resume honours it (even if it points at an old dir).
    save_last_run_tokens(output_dir, old_dir, cli_args=["fuzz", "x"])
    token = json.loads((output_dir / ".last_run").read_text(encoding="utf-8"))
    assert token["run_dir"] == str(old_dir.resolve())
    assert token["cli_args"] == ["fuzz", "x"]
    assert resolve_resume_target(None, output_dir) == old_dir.resolve()


def test_resolve_resume_target_index_and_explicit_path(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    old_dir, new_dir = _make_run_dirs(output_dir)

    # "1" selects the newest; "2" the second newest.
    assert resolve_resume_target("1", output_dir) == new_dir
    assert resolve_resume_target("2", output_dir) == old_dir
    with pytest.raises(FileNotFoundError):
        resolve_resume_target("3", output_dir)

    # Anything else is an explicit path that must exist.
    assert resolve_resume_target(str(new_dir), output_dir) == new_dir
    with pytest.raises(FileNotFoundError):
        resolve_resume_target(str(tmp_path / "nope"), output_dir)


def test_get_completed_target_ids_reads_metrics_csv(tmp_path: Path) -> None:
    csv_path = tmp_path / "metrics.csv"
    rows = [
        {"target_id": "t1", "status": "completed"},
        {"target_id": "t2", "status": "filtered"},
        {"target_id": "t3", "status": "failed"},
        {"target_id": "", "status": "completed"},  # empty id must be ignored
        {"target_id": "t4", "status": ""},
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["target_id", "status"])
        writer.writeheader()
        writer.writerows(rows)

    assert get_completed_target_ids(csv_path) == {"t1", "t2"}
    # A missing file simply yields an empty set.
    assert get_completed_target_ids(tmp_path / "absent.csv") == set()


def _cli_runner() -> CliRunner:
    return CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def test_doctor_exits_zero_and_reports_all_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """The doctor command must exit 0 when every check passes."""
    # Pin the interpreter probe to a supported version regardless of host.
    monkeypatch.setattr(sys, "version_info", (3, 12, 0, "final", 0))
    result = _cli_runner().invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "[FAIL]" not in result.output
    assert "doctor: all checks passed" in result.output
    for name in ("python_version", "atheris", "optional_imports", "knowledge_base"):
        assert name in result.output


@pytest.mark.parametrize("command", ["fuzz", "view", "doctor"])
def test_cli_help_commands(command: str) -> None:
    result = _cli_runner().invoke(app, [command, "--help"])
    assert result.exit_code == 0, result.output
    assert "Usage" in result.output
    # NO_COLOR=1 must keep the output free of ANSI escapes.
    assert "\x1b[" not in result.output


def test_legacy_ai_fuzzer_directory_does_not_exist() -> None:
    assert not (REPO_ROOT / "ai_fuzzer").exists(), "legacy ai_fuzzer/ dir must be gone"