"""Unit + live bwrap benchmarks for the arena_bench module."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from fuzzer_llm.benchmarks.arena_bench import (
    SUITE_VERSION,
    BenchmarkScoreboard,
    BenchmarkTrialResult,
    list_benchmarks,
    plan_benchmark_suite,
    run_benchmark_suite,
)

REQUIRED_BENCHMARKS = (
    "magic_header",
    "crc32_tlv",
    "stack_overflow",
    "integer_overflow",
    "stateful_protocol",
)


def test_list_and_plan_benchmarks_zero_exec() -> None:
    """list_benchmarks exposes the full suite and plan_benchmark_suite is JSON-serializable."""

    specs = list_benchmarks()
    assert len(specs) >= 5
    seen = {spec.id for spec in specs}
    for benchmark_id in REQUIRED_BENCHMARKS:
        assert benchmark_id in seen

    plan = plan_benchmark_suite()
    assert isinstance(plan, dict)
    assert plan["suite_version"] == SUITE_VERSION
    assert plan["duration_secs"] == 5
    assert plan["benchmarks"]
    assert [b["id"] for b in plan["benchmarks"]] == list(REQUIRED_BENCHMARKS)
    for spec in plan["benchmarks"]:
        for key in (
            "id",
            "name",
            "category",
            "description",
            "c_source_sha256",
            "c_source_length",
        ):
            assert key in spec
        assert spec["id"] in REQUIRED_BENCHMARKS
        assert spec["c_source_length"] > 0

    assert len(plan["trials"]) == len(REQUIRED_BENCHMARKS) * 2

    # The whole plan must survive a JSON round-trip.
    json.loads(json.dumps(plan))


def test_run_benchmark_suite_refuses_without_danger_flag(tmp_path: Path) -> None:
    """Refuse to execute created code unless the caller opts in explicitly."""

    with pytest.raises(PermissionError):
        run_benchmark_suite(
            benchmark_ids=["magic_header"],
            duration_secs=2,
            work_dir=tmp_path,
            dangerously_execute_created_code=False,
        )


def test_live_benchmark_magic_header_and_stack_overflow_in_bwrap(tmp_path: Path) -> None:
    """Both benchmarks must be smashed inside a live bwrap sandbox."""

    if shutil.which("clang") is None or shutil.which("bwrap") is None:
        pytest.skip("clang and bwrap are required for the live sandbox test")

    board = run_benchmark_suite(
        benchmark_ids=["magic_header", "stack_overflow"],
        duration_secs=4,
        work_dir=tmp_path,
        dangerously_execute_created_code=True,
    )

    assert isinstance(board, BenchmarkScoreboard)
    assert len(board.trials) == 4
    modes_by_benchmark: dict[str, list[BenchmarkTrialResult]] = {}
    for trial in board.trials:
        assert isinstance(trial, BenchmarkTrialResult)
        modes_by_benchmark.setdefault(trial.benchmark_id, []).append(trial)

    for benchmark_id in ("magic_header", "stack_overflow"):
        trials = modes_by_benchmark[benchmark_id]
        assert len(trials) == 2
        fuzzerllm_trials = [
            trial for trial in trials if trial.mode == "fuzzerllm"
        ]
        assert len(fuzzerllm_trials) == 1
        fuzzerllm = fuzzerllm_trials[0]
        assert fuzzerllm.seeds_seeded >= 1
        assert fuzzerllm.bug_found is True

    # to_dict must be JSON-serializable and to_markdown must surface the key terms.
    json.dumps(board.to_dict())
    markdown = board.to_markdown()
    assert "magic_header" in markdown
    assert "fuzzerllm" in markdown


def test_live_benchmark_crc32_tlv_with_custom_mutator_in_bwrap(tmp_path: Path) -> None:
    """The crc32_tlv benchmark must compile, execute, and report coverage in bwrap."""

    if shutil.which("clang") is None or shutil.which("bwrap") is None:
        pytest.skip("clang and bwrap are required for the live sandbox test")

    board = run_benchmark_suite(
        benchmark_ids=["crc32_tlv"],
        duration_secs=4,
        work_dir=tmp_path,
        dangerously_execute_created_code=True,
    )

    assert len(board.trials) == 2
    for trial in board.trials:
        assert trial.error is None
        assert trial.exit_code == 0
        assert trial.max_cov_edges >= 0

    fuzzerllm_trials = [
        trial for trial in board.trials if trial.mode == "fuzzerllm"
    ]
    assert len(fuzzerllm_trials) == 1
    fuzzerllm = fuzzerllm_trials[0]
    assert fuzzerllm.seeds_seeded >= 1
    assert fuzzerllm.max_cov_edges >= 1 or fuzzerllm.bug_found is True
