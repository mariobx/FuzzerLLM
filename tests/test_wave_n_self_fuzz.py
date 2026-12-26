"""Wave N M595: Adversarial Self-Fuzzing Suite v5 — deterministic seeded random."""

from __future__ import annotations

import math
import random
import time

import pytest

from fuzzer_llm.verification.coverage_frontier import (
    FrontierBlocker,
    compute_coverage_frontier,
    summarize_frontier,
)

# ---------------------------------------------------------------------------
# Deterministic seeded RNG
# ---------------------------------------------------------------------------
SEED = 595
_rng = random.Random(SEED)

HOSTILE_NAMES = [
    "foo; system('id');\n",
    "a`b$c",
    "\x00\ud800",
    "A" * 5000,
    "",
    "'; DROP TABLE--",
    "<script>alert(1)</script>",
    "\n\n",
    "\x0d\x0a",
    "\u202e_reversed",
]

LANGUAGES = ["c", "rust", "python", "go", "unknown"]


def _random_unicode_name(rng: random.Random, length: int = 8) -> str:
    """Generate a random unicode string of given length."""
    return "".join(chr(rng.randint(0x20, 0xFFFF)) for _ in range(length))


# ---------------------------------------------------------------------------
# Test 1: compute_coverage_frontier — empty / degenerate graphs
# ---------------------------------------------------------------------------
class TestComputeCoverageFrontierDegenerate:
    """Hostile/degenerate inputs to compute_coverage_frontier must not crash."""

    def test_empty_graph(self) -> None:
        result = compute_coverage_frontier({}, set())
        assert result == []

    def test_empty_covered_set(self) -> None:
        graph = {"main": ["foo", "bar"]}
        result = compute_coverage_frontier(graph, set())
        assert result == []

    def test_covered_fns_as_invalid_type(self) -> None:
        graph = {"main": ["foo"]}
        result = compute_coverage_frontier(graph, 12345)  # type: ignore[arg-type]
        assert result == []

    def test_non_dict_graph(self) -> None:
        result = compute_coverage_frontier("not a dict", {"main"})  # type: ignore[arg-type]
        assert result == []


# ---------------------------------------------------------------------------
# Test 2: compute_coverage_frontier — hostile function names
# ---------------------------------------------------------------------------
class TestComputeCoverageFrontierHostileNames:
    """Hostile identifiers must not cause crashes or injection."""

    @pytest.mark.parametrize("name", HOSTILE_NAMES)
    def test_hostile_caller_name(self, name: str) -> None:
        graph = {name: [f"{name}_callee"]}
        result = compute_coverage_frontier(graph, {name}, top_k=5)
        # Must not crash; results are valid
        assert isinstance(result, list)
        for b in result:
            assert isinstance(b, FrontierBlocker)
            assert b.sink_roi_score >= 0.0
            assert b.sink_roi_score <= 100.0

    @pytest.mark.parametrize("name", HOSTILE_NAMES)
    def test_hostile_callee_name(self, name: str) -> None:
        graph = {"main": [name]}
        result = compute_coverage_frontier(graph, {"main"}, top_k=5)
        assert isinstance(result, list)

    def test_unicode_function_names_random(self) -> None:
        rng = random.Random(SEED + 1)
        graph: dict[str, list[str]] = {}
        covered: set[str] = set()
        for i in range(20):
            caller = _random_unicode_name(rng, 6)
            callee = _random_unicode_name(rng, 6)
            graph.setdefault(caller, []).append(callee)
            if i < 10:
                covered.add(caller)
        result = compute_coverage_frontier(graph, covered, top_k=100)
        for b in result:
            assert math.isfinite(b.sink_roi_score)
            assert 0.0 <= b.sink_roi_score <= 100.0


# ---------------------------------------------------------------------------
# Test 3: compute_coverage_frontier — 50-node dense cycle
# ---------------------------------------------------------------------------
class TestComputeCoverageFrontierDenseCycle:
    """50-node fully-connected cycle must not exceed time or crash."""

    def test_dense_cycle_50_nodes(self) -> None:
        nodes = [f"fn_{i:03d}" for i in range(50)]
        graph: dict[str, list[str]] = {}
        for i, node in enumerate(nodes):
            # Each node points to next + random backward edges
            graph[node] = [nodes[(i + 1) % 50]]
            for _ in range(5):
                graph[node].append(nodes[_rng.randint(0, 49)])
        covered = set(nodes[:10])
        result = compute_coverage_frontier(graph, covered, top_k=50)
        assert isinstance(result, list)
        for b in result:
            assert 0.0 <= b.sink_roi_score <= 100.0
            assert math.isfinite(b.sink_roi_score)


# ---------------------------------------------------------------------------
# Test 4: NaN / Inf / negative weights
# ---------------------------------------------------------------------------
class TestComputeCoverageFrontierHostileWeights:
    """NaN, Inf, -Inf, negative, and non-numeric weights are sanitized."""

    def test_nan_inf_weights(self) -> None:
        graph = {"main": ["a", "b", "c"]}
        weights = {
            "a": float("nan"),
            "b": float("inf"),
            "c": float("-inf"),
            "main": -999.0,
        }
        result = compute_coverage_frontier(
            graph, {"main"}, sink_weights=weights, top_k=10
        )
        for b in result:
            assert math.isfinite(b.sink_roi_score)
            assert 0.0 <= b.sink_roi_score <= 100.0

    def test_extreme_top_k(self) -> None:
        graph = {"main": ["x", "y"]}
        result_huge = compute_coverage_frontier(graph, {"main"}, top_k=2**31)
        result_neg = compute_coverage_frontier(graph, {"main"}, top_k=-5)
        # top_k=-5 -> max(0, -5)=0 -> empty list
        assert result_neg == []
        assert isinstance(result_huge, list)

    def test_self_loop_nodes(self) -> None:
        graph = {"a": ["a"], "b": ["b", "a"]}
        result = compute_coverage_frontier(graph, {"a", "b"}, top_k=10)
        for b in result:
            assert math.isfinite(b.sink_roi_score)
            assert 0.0 <= b.sink_roi_score <= 100.0


# ---------------------------------------------------------------------------
# Test 5: summarize_frontier
# ---------------------------------------------------------------------------
class TestSummarizeFrontier:
    """summarize_frontier must not crash on valid or empty blocker lists."""

    def test_empty_blockers(self) -> None:
        summary = summarize_frontier([])
        assert summary["blocker_count"] == 0
        assert summary["total_uncovered_callees"] == 0
        assert summary["top_blocker"] is None
        assert summary["max_roi_score"] == 0.0

    def test_with_blockers(self) -> None:
        graph = {"main": ["a", "b", "c"]}
        blockers = compute_coverage_frontier(graph, {"main"}, top_k=10)
        if blockers:
            summary = summarize_frontier(blockers)
            assert summary["blocker_count"] == len(blockers)
            assert summary["max_roi_score"] >= 0.0
            assert summary["max_roi_score"] <= 100.0
            assert summary["top_blocker"] is not None


# ---------------------------------------------------------------------------
# Test 6: Total wall-clock budget < 2.0s
# ---------------------------------------------------------------------------
class TestWallClockBudget:
    """Entire adversarial suite must complete within 2.0 seconds."""

    def test_total_elapsed_under_2s(self) -> None:
        start = time.perf_counter()

        # Exercise degenerate paths
        compute_coverage_frontier({}, set())
        compute_coverage_frontier("bad", {"x"})  # type: ignore[arg-type]

        # Hostile names
        for name in HOSTILE_NAMES:
            for lang in LANGUAGES:
                compute_coverage_frontier(
                    {name: [f"{lang}_{name}"]}, {name}, top_k=5
                )

        # 50-node dense cycle
        nodes = [f"cyc_{i}" for i in range(50)]
        graph = {n: [nodes[(i + 2) % 50] for i in range(50)] for n in nodes}
        compute_coverage_frontier(graph, set(nodes[:25]), top_k=100)

        # NaN/Inf weights
        w = {"a": float("nan"), "b": float("inf"), "c": -1.0}
        compute_coverage_frontier(
            {"main": ["a", "b", "c"]}, {"main"}, sink_weights=w
        )

        # summarize on empty and non-empty
        summarize_frontier([])
        summarize_frontier(
            compute_coverage_frontier({"r": ["z"]}, {"r"})
        )

        elapsed = time.perf_counter() - start
        assert elapsed < 2.0, f"Elapsed {elapsed:.3f}s exceeded 2.0s budget"