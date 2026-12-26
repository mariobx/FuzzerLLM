from __future__ import annotations

import json
import math
import tempfile
from pathlib import Path

import pytest

from fuzzer_llm.target_ingestion.harmonic_distance import (
    compute_sink_distances,
    export_distance_map,
    rank_functions_directed,
)


@pytest.fixture
def tmp_path() -> Path:
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


class TestLinearChainRanking:
    def test_linear_chain_order(self) -> None:
        graph = {"main": ["parse"], "parse": ["sink"], "sink": []}
        targets = {"sink"}
        d = compute_sink_distances(graph, targets)

        assert math.isfinite(d["sink"])
        assert math.isfinite(d["parse"])
        assert math.isfinite(d["main"])
        assert d["sink"] < d["parse"] < d["main"]

    def test_deterministic_ranking_order(self) -> None:
        graph = {"main": ["parse"], "parse": ["sink"], "sink": []}
        targets = {"sink"}
        results = rank_functions_directed(compute_sink_distances(graph, targets))

        order = [fn for fn, _ in results]
        expected_order = ["sink", "parse", "main"]
        assert order == expected_order


class TestCyclesAndUnreachable:
    def test_cycle_no_infinite_loop(self) -> None:
        graph = {"a": ["b"], "b": ["a"]}
        targets = {"a"}
        d = compute_sink_distances(graph, targets)

        for fn in d:
            assert math.isfinite(d[fn]) or d[fn] == float("inf")

    def test_self_loop(self) -> None:
        graph = {"a": ["a"]}
        targets = {"a"}
        d = compute_sink_distances(graph, targets)

        assert math.isfinite(d["a"])
        assert d["a"] <= 1.0

    def test_unreachable_node_has_inf_distance(self) -> None:
        graph = {"dead": []}
        targets = {"sink"}
        d = compute_sink_distances(graph, targets)

        assert math.isinf(d["dead"])


class TestMultipleSinksHarmonicMean:
    def test_adjacent_to_two_sinks_beats_dist3(self) -> None:
        graph = {
            "start": ["mid1", "mid2"],
            "mid1": ["sink1"],
            "mid2": ["sink2"],
            "sink1": [],
            "sink2": [],
        }
        targets = {"sink1", "sink2"}
        d = compute_sink_distances(graph, targets)

        d["mid1"] + d["mid2"]
        adj_to_both_start_dist = d["start"]
        assert adj_to_both_start_dist < 3.0


class TestComplexityFusion:
    def test_alpha_half_boosts_high_complexity(self) -> None:
        graph = {"main": ["parse"], "parse": [], "other": []}
        targets = {"parse"}
        distances = compute_sink_distances(graph, targets)

        complexity = {"main": 10.0, "parse": 5.0, "other": 1.0}
        results = rank_functions_directed(distances, complexity, alpha=0.5)

        main_idx, parse_idx = [i for i, (fn, _) in enumerate(results) if fn in ["main", "parse"]]
        assert main_idx <= parse_idx

    def test_scores_in_valid_range(self) -> None:
        graph = {"a": []}
        targets = {"a"}
        d = compute_sink_distances(graph, targets)
        results = rank_functions_directed(d, alpha=0.5)

        for _, score in results:
            assert 0.0 <= score <= 1.0


class TestExportDistanceMap:
    def test_valid_json_output(self, tmp_path: Path) -> None:
        graph = {"main": ["parse"], "parse": []}
        targets = {"parse"}
        distances = compute_sink_distances(graph, targets)

        path = tmp_path / "dist.json"
        exported = export_distance_map(distances, path)

        assert isinstance(exported, dict)
        for _fn, dist in exported.items():
            assert math.isfinite(dist)

    def test_unreachable_count(self, tmp_path: Path) -> None:
        graph = {"a": [], "b": []}
        targets = {"target"}
        distances = compute_sink_distances(graph, targets)

        path = tmp_path / "dist.json"
        export_distance_map(distances, path)

        json_data = json.loads(path.read_text())
        assert json_data["unreachable_count"] == 2
        assert len(json_data["distances"]) == 1 and "target" in json_data["distances"]