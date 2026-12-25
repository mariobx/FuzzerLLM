"""Tests for fuzzer_llm.verification.fleet_planner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fuzzer_llm.verification.fleet_planner import (
    FleetDeploymentPlan,
    HostSpec,
    TargetWeight,
    plan_fleet_deployment,
    write_fleet_plan,
)


def _make_plan(
    campaign_name: str,
    hosts: list[HostSpec],
    targets: list[TargetWeight],
    *,
    reserve_cores_per_host: int = 1,
    max_mem_per_worker_mb: int = 2048,
) -> FleetDeploymentPlan:
    return plan_fleet_deployment(
        campaign_name,
        hosts,
        targets,
        reserve_cores_per_host=reserve_cores_per_host,
        max_mem_per_worker_mb=max_mem_per_worker_mb,
    )


def test_plan_multi_host_ensemble_allocation() -> None:
    worker_a = HostSpec(
        host_id="worker-a",
        cpu_cores=16,
        ram_gb=64.0,
        has_bwrap=True,
        has_clang=True,
        has_cargo=True,
        has_go=False,
        has_python=True,
    )
    worker_b = HostSpec(
        host_id="worker-b",
        cpu_cores=8,
        ram_gb=32.0,
        has_bwrap=True,
        has_clang=True,
        has_cargo=False,
        has_go=True,
        has_python=True,
    )
    c_parser = TargetWeight(
        target_id="c_parser",
        language="c",
        binary_path="/bin/c_parser",
        roi_score=9.5,
    )
    rust_codec = TargetWeight(
        target_id="rust_codec",
        language="rust",
        binary_path="/bin/rust_codec",
        roi_score=7.0,
    )
    go_http = TargetWeight(
        target_id="go_http",
        language="go",
        binary_path="/bin/go_http",
        roi_score=5.0,
    )

    plan = _make_plan("ensemble", [worker_a, worker_b], [c_parser, rust_codec, go_http])

    assert plan.hosts_used == 2
    assert plan.total_cores_allocated <= (16 - 1) + (8 - 1)
    assert plan.estimated_aggregate_execs_per_sec > 0

    for a in plan.assignments:
        if a.target_id == "rust_codec":
            assert a.host_id == "worker-a"
        if a.target_id == "go_http":
            assert a.host_id == "worker-b"

    json.dumps(plan.to_dict())

    md = plan.to_markdown()
    assert "worker-a" in md
    assert "worker-b" in md
    assert "c_parser" in md
    assert "rust_codec" in md
    assert "go_http" in md


def test_skips_host_without_bwrap_and_warns() -> None:
    no_bwrap = HostSpec(
        host_id="no_bwrap",
        cpu_cores=4,
        ram_gb=8.0,
        has_bwrap=False,
        has_clang=True,
        has_cargo=False,
        has_go=False,
        has_python=True,
    )
    with_bwrap = HostSpec(
        host_id="with_bwrap",
        cpu_cores=4,
        ram_gb=8.0,
        has_bwrap=True,
        has_clang=True,
        has_cargo=False,
        has_go=False,
        has_python=True,
    )
    target = TargetWeight(
        target_id="c_target",
        language="c",
        binary_path="/bin/c_target",
        roi_score=5.0,
    )

    plan = _make_plan("bwrap_check", [no_bwrap, with_bwrap], [target])

    assert all(a.host_id != "no_bwrap" for a in plan.assignments)
    assert any("bwrap" in w for w in plan.warnings)


def test_empty_inputs_raise_and_write_plan(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _make_plan("empty_hosts", [], [TargetWeight("t", "c", "/bin/t", 1.0)])

    with pytest.raises(ValueError):
        _make_plan(
            "empty_targets",
            [HostSpec("h", 4, 8.0)],
            [],
        )

    worker_a = HostSpec(
        host_id="worker-a",
        cpu_cores=16,
        ram_gb=64.0,
        has_bwrap=True,
        has_clang=True,
        has_cargo=True,
        has_go=False,
        has_python=True,
    )
    c_parser = TargetWeight(
        target_id="c_parser",
        language="c",
        binary_path="/bin/c_parser",
        roi_score=9.5,
    )
    plan = _make_plan("write_test", [worker_a], [c_parser])

    out_dir = tmp_path / "fleet"
    json_path, md_path = write_fleet_plan(plan, out_dir)

    assert json_path == out_dir / "fleet_plan.json"
    assert md_path == out_dir / "fleet_plan.md"
    assert json_path.is_file()
    assert md_path.is_file()
    assert json_path.parent == out_dir
    assert md_path.parent == out_dir
    assert json.loads(json_path.read_text())["campaign_name"] == "write_test"
    assert "worker-a" in md_path.read_text()
