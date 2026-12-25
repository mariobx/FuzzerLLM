"""Deterministic unit tests for fuzzer_llm.verification.coverage_guided_minimizer."""

import json

import pytest

from fuzzer_llm.verification.coverage_guided_minimizer import (
    SeedCoverageProfile,
    SetCoverMinimizationReport,
    minimize_corpus_set_cover,
    minimize_lcov_seed_profiles,
    parse_lcov_hit_lines,
)


def test_greedy_set_cover_retains_100_percent_edges_and_prunes_redundant_large_seeds() -> None:
    e1, e2, e3 = "e1", "e2", "e3"
    profiles = [
        SeedCoverageProfile("s_big", 1000, frozenset({e1, e2})),
        SeedCoverageProfile("s_small_1", 10, frozenset({e1})),
        SeedCoverageProfile("s_small_2", 12, frozenset({e2})),
        SeedCoverageProfile("s_essential", 50, frozenset({e2, e3})),
        SeedCoverageProfile("s_dup", 500, frozenset({e1, e2})),
    ]
    rep = minimize_corpus_set_cover(profiles)
    assert rep.total_edges == 3
    assert rep.retained_edges == 3
    assert rep.coverage_retention_pct == 100.0
    assert "s_essential" in rep.kept_seed_ids
    assert "s_small_1" in rep.kept_seed_ids
    assert "s_big" in rep.pruned_seed_ids
    assert "s_dup" in rep.pruned_seed_ids
    assert rep.kept_seeds == 2
    assert rep.byte_reduction_pct > 90.0
    json.dumps(rep.to_dict())
    assert "100.0" in rep.to_markdown()


def test_lcov_parsing_and_end_to_end_minimization() -> None:
    lcov_a = "SF:mod.c\nDA:10,1\nDA:20,1\nDA:30,1\nBRDA:10,0,0,1\nend_of_record\n"
    lcov_b = "SF:mod.c\nDA:10,1\nDA:20,1\nDA:30,1\nBRDA:10,0,0,1\nend_of_record\n"
    lcov_c = "SF:mod.c\nDA:10,1\nDA:20,1\nDA:30,1\nDA:42,1\nBRDA:10,0,0,1\nend_of_record\n"
    assert parse_lcov_hit_lines(lcov_a) == frozenset({"mod.c:10", "mod.c:20", "mod.c:30"})
    assert parse_lcov_hit_lines(lcov_c) == frozenset({"mod.c:10", "mod.c:20", "mod.c:30", "mod.c:42"})
    seed_lcov_map = {
        "seed_a": (1000, lcov_a),
        "seed_b": (100, lcov_b),
        "seed_c": (50, lcov_c),
    }
    rep = minimize_lcov_seed_profiles(seed_lcov_map)
    assert rep.total_edges == 4
    assert rep.retained_edges == 4
    assert rep.coverage_retention_pct == 100.0
    assert "seed_c" in rep.kept_seed_ids
    assert "seed_a" in rep.pruned_seed_ids
    assert rep.kept_seeds == 1
    assert rep.byte_reduction_pct > 90.0


def test_empty_profiles_safe() -> None:
    rep = minimize_corpus_set_cover([])
    assert rep.kept_seeds == 0
    assert rep.coverage_retention_pct == 100.0
    assert rep.total_edges == 0
    assert rep.retained_edges == 0
    assert rep.input_seeds == 0
    assert rep.pruned_seeds == 0
    assert rep.kept_seed_ids == []
    assert rep.pruned_seed_ids == []
    assert rep.input_bytes == 0
    assert rep.kept_bytes == 0
    assert rep.byte_reduction_pct == 100.0
    assert isinstance(rep, SetCoverMinimizationReport)
    json.dumps(rep.to_dict())
    assert "100.0" in rep.to_markdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
