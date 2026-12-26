"""Unit tests for adaptive_grammar.py – Wave F M528."""

import math
import random

from fuzzer_llm.verification.adaptive_grammar import (
    TemplateWeight,
    init_template_weights,
    sample_weighted_template,
    select_top_templates,
    update_template_weights,
)


def _make_grammar():
    return [
        {"template_id": "t1"},
        {"template_id": "t2"},
        {"template_id": "t3"},
    ]


def test_update_template_weights_rewards_edge_gain_and_decays_stale():
    grammar = _make_grammar()
    weights = init_template_weights(grammar)

    # Round 1: t2 gets +12 edges, t1/t3 get 0
    update_template_weights(grammar, {"t1": 0, "t2": 12, "t3": 0}, weights=weights)
    r1 = {tid: tw.weight for tid, tw in weights.items()}

    # Round 2
    update_template_weights(grammar, {"t1": 0, "t2": 12, "t3": 0}, weights=weights)
    r2 = {tid: tw.weight for tid, tw in weights.items()}

    # Round 3
    update_template_weights(grammar, {"t1": 0, "t2": 12, "t3": 0}, weights=weights)
    r3 = {tid: tw.weight for tid, tw in weights.items()}

    # t2 weight strictly exceeds t1 and t3 after each round
    for rnd in (r1, r2, r3):
        assert rnd["t2"] > rnd["t1"]
        assert rnd["t2"] > rnd["t3"]

    # t1 and t3 decay monotonically (no reward added)
    assert r1["t1"] < 1.0  # initial weight was 1.0, decayed to 0.9
    assert r2["t1"] < r1["t1"]
    assert r3["t1"] < r2["t1"]

    assert r1["t3"] < 1.0
    assert r2["t3"] < r1["t3"]
    assert r3["t3"] < r2["t3"]

    # All weights never drop below min_weight
    for tw in weights.values():
        assert tw.weight >= 0.05


def test_sample_weighted_template_prefers_higher_weight_deterministically():
    grammar = _make_grammar()
    weights: dict[str, TemplateWeight] = {
        "t1": TemplateWeight(template_id="t1", weight=1.0),
        "t2": TemplateWeight(template_id="t2", weight=50.0),
        "t3": TemplateWeight(template_id="t3", weight=1.0),
    }

    rng = random.Random(42)
    counts: dict[str, int] = {"t1": 0, "t2": 0, "t3": 0}

    for _ in range(200):
        tw = sample_weighted_template(grammar, weights, rng=rng)
        assert tw is not None
        counts[tw.template_id] += 1

    # t2 (highest weight) should be sampled most often
    assert counts["t2"] > counts["t1"]
    assert counts["t2"] > counts["t3"]

    # selections counter matches actual sample count per template
    total = sum(counts.values())
    assert total == 200
    for tid, cnt in counts.items():
        assert weights[tid].selections == cnt


def test_select_top_templates_and_hostile_deltas():
    grammar = _make_grammar()
    weights: dict[str, TemplateWeight] = {
        "t1": TemplateWeight(template_id="t1", weight=2.0),
        "t2": TemplateWeight(template_id="t2", weight=10.0),
        "t3": TemplateWeight(template_id="t3", weight=5.0),
    }

    # select_top_templates returns highest-weighted first, k=2
    top = select_top_templates(grammar, weights, k=2)
    assert len(top) == 2
    assert top[0].template_id == "t2"
    assert top[1].template_id == "t3"

    # Hostile deltas: NaN, Inf, negative — should never raise
    hostile = {"t1": float("nan"), "t2": float("inf"), "t3": -5}
    w2 = init_template_weights(grammar)
    result = update_template_weights(grammar, hostile, weights=w2)
    for tw in result.values():
        assert not math.isnan(tw.weight)
        assert not math.isinf(tw.weight)
        assert tw.weight >= 0.05

    # Empty grammar never raises
    empty_result = update_template_weights([], {}, weights={})
    assert empty_result == {}
    assert select_top_templates([], {}, k=3) == []
    assert sample_weighted_template([], {}, rng=random.Random(0)) is None