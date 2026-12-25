"""Deterministic unit tests for the mutation feedback scheduler."""

import json

import pytest

from fuzzer_llm.verification.mutation_feedback_scheduler import MutationOperatorScheduler


def test_exp3_shifts_weight_to_winning_operator_and_respects_floor():
    sched = MutationOperatorScheduler(algorithm="exp3")
    for _ in range(15):
        sched.record_outcome("custom_mutator", new_edges=1, new_crashes=1)
    for _ in range(15):
        sched.record_outcome("bitflip")

    weights = sched.weights()
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-6)
    assert all(w >= 0.02 for w in weights.values())
    assert weights["custom_mutator"] > weights["bitflip"] * 2.0

    snapshot = sched.snapshot()
    assert snapshot.top_operator == "custom_mutator"
    json.dumps(snapshot.to_dict())
    assert "custom_mutator" in snapshot.to_markdown()


def test_ucb1_explores_all_operators_first_then_exploits():
    sched = MutationOperatorScheduler(operators=["a", "b", "c"], algorithm="ucb1")
    first_three = set()
    for _ in range(3):
        op = sched.recommend_next()
        first_three.add(op)
        sched.record_outcome(op, new_edges=0)
    assert first_three == {"a", "b", "c"}

    for _ in range(10):
        sched.record_outcome("b", new_edges=1)
    for _ in range(10):
        sched.record_outcome("a")
        sched.record_outcome("c")

    weights = sched.weights()
    assert weights["b"] == max(weights.values())


def test_plateau_reset_and_persistence_roundtrip():
    sched = MutationOperatorScheduler(operators=["x", "y"], algorithm="exp3", plateau_reset_steps=5)
    for _ in range(5):
        sched.record_outcome("x", new_edges=1)
    biased_max = max(sched.weights().values())

    for _ in range(6):
        sched.record_outcome("y")

    weights = sched.weights()
    assert max(weights.values()) < biased_max

    restored = MutationOperatorScheduler.from_dict(sched.to_dict())
    assert restored.snapshot().step == sched.snapshot().step
    assert restored.weights() == sched.weights()
    assert restored.snapshot().algorithm == sched.snapshot().algorithm

    with pytest.raises(ValueError):
        MutationOperatorScheduler(gamma=0.0)
    with pytest.raises(KeyError):
        sched.record_outcome("unknown_op")
