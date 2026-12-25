"""Tests for fuzzer_llm.verification.bandit_scheduler."""

import json

import pytest

from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
)


def test_shifts_cores_from_plateaued_target_to_hot_target():
    a = TargetTelemetryState(
        target_id="A",
        current_cores=6,
        execs_total=1000,
        execs_per_sec=10.0,
        cov_edges=500,
        recent_edge_gain=0,
        plateau_secs=1800.0,
        crashes_found=0,
        pulls=20,
    )
    b = TargetTelemetryState(
        target_id="B",
        current_cores=2,
        execs_total=500,
        execs_per_sec=20.0,
        cov_edges=300,
        recent_edge_gain=85,
        plateau_secs=0.0,
        crashes_found=2,
        pulls=5,
    )
    rep = allocate_bandit_cores([a, b], total_cores=8, total_rounds=25)
    dec_a = next(d for d in rep.decisions if d.target_id == "A")
    dec_b = next(d for d in rep.decisions if d.target_id == "B")
    assert sum(d.recommended_cores for d in rep.decisions) == 8
    assert dec_b.recommended_cores > dec_a.recommended_cores
    assert rep.rebalanced is True
    assert sum(d.energy_share for d in rep.decisions) == pytest.approx(1.0, abs=1e-5)


def test_exploration_bonus_favors_unexplored_target():
    u = TargetTelemetryState(
        target_id="U",
        current_cores=4,
        execs_total=100,
        execs_per_sec=10.0,
        cov_edges=100,
        recent_edge_gain=10,
        plateau_secs=0.0,
        crashes_found=1,
        pulls=1,
    )
    e = TargetTelemetryState(
        target_id="E",
        current_cores=4,
        execs_total=100,
        execs_per_sec=10.0,
        cov_edges=100,
        recent_edge_gain=10,
        plateau_secs=0.0,
        crashes_found=1,
        pulls=50,
    )
    rep = allocate_bandit_cores([u, e], total_cores=8, total_rounds=25)
    dec_u = next(d for d in rep.decisions if d.target_id == "U")
    dec_e = next(d for d in rep.decisions if d.target_id == "E")
    assert dec_u.ucb1_score > dec_e.ucb1_score


def test_exact_core_conservation_and_min_cores():
    for n in (1, 3, 5, 7):
        for total_cores in (3, 4, 5, 6, 7, 8, 10, 12, 16, 20, 24, 32):
            states = [
                TargetTelemetryState(
                    target_id=f"T{i}",
                    current_cores=1,
                    execs_total=100,
                    execs_per_sec=10.0,
                    cov_edges=100,
                    recent_edge_gain=5,
                    plateau_secs=0.0,
                    crashes_found=0,
                    pulls=3,
                )
                for i in range(n)
            ]
            rep = allocate_bandit_cores(states, total_cores=total_cores, total_rounds=10)
            assert sum(d.recommended_cores for d in rep.decisions) == total_cores
            assert all(d.recommended_cores >= 0 for d in rep.decisions)


def test_invalid_inputs_and_serialization():
    with pytest.raises(ValueError):
        allocate_bandit_cores([], total_cores=4, total_rounds=10)
    with pytest.raises(ValueError):
        allocate_bandit_cores(
            [
                TargetTelemetryState(
                    target_id="X",
                    current_cores=1,
                    execs_total=10,
                    execs_per_sec=1.0,
                    cov_edges=10,
                    recent_edge_gain=1,
                    plateau_secs=0.0,
                    crashes_found=0,
                    pulls=1,
                )
            ],
            total_cores=0,
            total_rounds=10,
        )
    states = [
        TargetTelemetryState(
            target_id="A",
            current_cores=2,
            execs_total=100,
            execs_per_sec=10.0,
            cov_edges=100,
            recent_edge_gain=5,
            plateau_secs=0.0,
            crashes_found=0,
            pulls=3,
        ),
        TargetTelemetryState(
            target_id="B",
            current_cores=2,
            execs_total=100,
            execs_per_sec=10.0,
            cov_edges=100,
            recent_edge_gain=5,
            plateau_secs=0.0,
            crashes_found=0,
            pulls=3,
        ),
    ]
    rep = allocate_bandit_cores(states, total_cores=4, total_rounds=10)
    json.dumps(rep.to_dict())
    md = rep.to_markdown()
    assert "A" in md
    assert "B" in md
