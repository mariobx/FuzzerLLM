from __future__ import annotations

from collections import namedtuple

from fuzzer_llm.verification.harness_pruner import (
    PruneReport,
    prune_harness_batch,
)

HarnessData = namedtuple("HarnessData", ["target_id", "total_score", "grade"])


def test_prune_harness_batch_basic() -> None:
    """Test basic pruning logic with score and coverage filtering."""

    # Create 4 simple harness objects using SimpleNamespace equivalent
    items = [
        HarnessData("h_a", 90, "A"),   # high score, high coverage
        HarnessData("h_b", 75, "B"),   # medium score, medium coverage
        HarnessData("h_f", 40, "F"),   # below min_score (40 < 55)
        HarnessData("h_c", 65, "C"),   # higher than h_f but zero coverage when better options exist
    ]

    # Coverage map for filtering
    coverage_map = {
        "h_a": 120,
        "h_b": 45,
        "h_f": 10,
        "h_c": 0,
    }

    # Run pruning
    rep: PruneReport = prune_harness_batch(items, coverage_map, min_score=55)

    # Verify h_f is pruned (below min_score of 55)
    assert "h_f" in rep.pruned_ids

    # Verify h_c is pruned (zero coverage when better options exist)
    assert "h_c" in rep.pruned_ids

    # Verify kept harnesses
    assert "h_a" in rep.kept_ids
    assert "h_b" in rep.kept_ids

    # Verify h_a ranks ahead of h_b
    assert rep.kept_ids[0] == "h_a"

    # Verify to_markdown renders cleanly without errors
    markdown = rep.to_markdown()
    assert isinstance(markdown, str) and len(markdown) > 0


def test_prune_harness_batch_to_dict() -> None:
    """Test that to_dict returns proper structure."""

    items = [
        HarnessData("h_a", 90, "A"),
        HarnessData("h_b", 75, "B"),
    ]

    coverage_map = {"h_a": 120, "h_b": 45}

    rep: PruneReport = prune_harness_batch(items, coverage_map, min_score=55)

    # to_dict should return a dict with kept_ids and pruned_ids keys
    d = rep.to_dict()
    assert isinstance(d, dict)
    assert "kept_ids" in d
    assert "pruned_ids" in d


def test_prune_harness_batch_with_max_keep() -> None:
    """Test pruning with max_keep constraint."""

    items = [
        HarnessData("h_a", 90, "A"),
        HarnessData("h_b", 75, "B"),
        HarnessData("h_c", 65, "C"),
        HarnessData("h_d", 60, "C"),
    ]

    coverage_map = {"h_a": 120, "h_b": 45, "h_c": 30, "h_d": 20}

    rep: PruneReport = prune_harness_batch(items, coverage_map, min_score=50, max_keep=2)

    # Verify at most max_keep items are kept
    assert len(rep.kept_ids) <= 2


def test_prune_harness_batch_empty_input() -> None:
    """Test pruning with empty input."""

    items: list = []

    coverage_map: dict[str, int] | None = None

    rep: PruneReport = prune_harness_batch(items, coverage_map, min_score=55)

    assert len(rep.kept_ids) == 0
    assert len(rep.pruned_ids) == 0


def test_prune_harness_batch_all_kept() -> None:
    """Test when no items are pruned (all above min_score)."""

    items = [
        HarnessData("h_a", 90, "A"),
        HarnessData("h_b", 75, "B"),
    ]

    coverage_map = {"h_a": 120, "h_b": 45}

    rep: PruneReport = prune_harness_batch(items, coverage_map, min_score=55)

    # All items should be kept
    assert "h_a" in rep.kept_ids
    assert "h_b" in rep.kept_ids
    assert len(rep.pruned_ids) == 0