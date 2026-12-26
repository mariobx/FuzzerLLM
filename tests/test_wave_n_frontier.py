"""Tests for coverage frontier blocker analysis."""

import math

from fuzzer_llm.verification.coverage_frontier import (
    compute_coverage_frontier,
    summarize_frontier,
)


def test_simple_frontier_identifies_parse_as_top_blocker():
    graph = {
        "main": ["parse"],
        "parse": ["decode"],
        "decode": ["memcpy_sink"],
        "memcpy_sink": [],
    }
    blockers = compute_coverage_frontier(
        graph, {"main", "parse"}, sink_weights={"memcpy_sink": 10.0}
    )

    assert len(blockers) == 1
    blocker = blockers[0]
    assert blocker.caller == "parse"
    assert blocker.uncovered_callees == ("decode",)
    assert blocker.depth == 1
    assert blocker.sink_roi_score == 6.0
    assert blocker.recommended_focus == "high_value_sink_gate"


def test_cycles_and_disconnected_components_have_bounded_scores():
    graph = {
        "a": ["b"],
        "b": ["c"],
        "c": ["a", "c"],
        "other": ["island"],
        "island": ["island"],
    }
    blockers = compute_coverage_frontier(graph, {"a", "other"})

    assert {b.caller for b in blockers} == {"a", "other"}
    for blocker in blockers:
        assert math.isfinite(blocker.sink_roi_score)
        assert 0.0 <= blocker.sink_roi_score <= 100.0
        assert 1 <= blocker.depth <= 17


def test_top_k_and_summary_report_exact_results():
    graph = {
        "r1": ["a"],
        "r2": ["b", "c"],
        "r3": ["d"],
        "a": [],
        "b": [],
        "c": [],
        "d": [],
    }
    weights = {"a": 9.0, "b": 2.0, "c": 2.0, "d": 1.0}
    full = compute_coverage_frontier(graph, {"r1", "r2", "r3"}, sink_weights=weights)
    limited = compute_coverage_frontier(
        graph, {"r1", "r2", "r3"}, sink_weights=weights, top_k=2
    )

    assert [b.caller for b in full] == ["r1", "r2", "r3"]
    assert len(limited) == 2
    assert compute_coverage_frontier(graph, {"r1"}, top_k=0) == []
    assert summarize_frontier(limited) == {
        "blocker_count": 2,
        "total_uncovered_callees": 3,
        "top_blocker": "r1",
        "max_roi_score": 9.0,
    }


def test_invalid_sink_weights_sanitize_safely():
    graph = {"main": ["sink"]}
    for weight in (float("nan"), float("inf"), -5.0):
        blockers = compute_coverage_frontier(
            graph, {"main"}, sink_weights={"sink": weight}
        )
        assert len(blockers) == 1
        score = blockers[0].sink_roi_score
        assert math.isfinite(score)
        assert 0.0 <= score <= 100.0


def test_empty_and_all_covered_graphs_and_empty_summary():
    assert compute_coverage_frontier({}, {"main"}) == []
    graph = {"main": ["parse"], "parse": []}
    assert compute_coverage_frontier(graph, {"main", "parse"}) == []
    summary = summarize_frontier([])
    assert summary["top_blocker"] is None
    assert summary["blocker_count"] == 0
    assert summary["total_uncovered_callees"] == 0