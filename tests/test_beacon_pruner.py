"""Deterministic offline tests for Beacon S&P '22 path pruner (Wave K M567)."""

from fuzzer_llm.ingestion.beacon_pruner import (
    PruningReport,
    _coerce_edges,
    compute_beacon_pruning,
)


def test_diamond_and_dead_branch_prunes_unreachable():
    # main -> parse -> sink (live) ; main -> dead -> log (dead branch)
    graph = {
        "main": ["parse", "dead"],
        "parse": ["sink"],
        "dead": ["log"],
    }
    report = compute_beacon_pruning(graph, ["sink"])
    assert report.reachable_nodes == ["main", "parse", "sink"]
    assert report.pruned_nodes == ["dead", "log"]
    # 3 pruned of 5 total nodes.
    assert report.reduction_ratio == 0.4


def test_cyclic_graph_terminates_and_prunes():
    # a -> b -> a (cycle) and c -> d -> c (dead cycle off the sink path)
    graph = {
        "a": ["b", "c"],
        "b": ["a", "sink"],
        "c": ["d"],
        "d": ["c"],
    }
    report = compute_beacon_pruning(graph, ["sink"])
    assert report.reachable_nodes == ["a", "b", "sink"]
    assert report.pruned_nodes == ["c", "d"]


def test_entry_points_intersection_and_edge_cases():
    # entry_points restricts to nodes on entry -> sink paths.
    graph = {
        "main": ["parse", "dead"],
        "parse": ["sink"],
        "dead": ["log"],
    }
    report = compute_beacon_pruning(graph, ["sink"], entry_points=["main"])
    assert report.reachable_nodes == ["main", "parse", "sink"]
    assert report.pruned_nodes == ["dead", "log"]

    # Missing sink is reported and contributes nothing to reachability.
    missing = compute_beacon_pruning({"main": ["parse"]}, ["ghost"])
    assert missing.missing_sinks == ["ghost"]
    assert missing.reachable_nodes == []

    # Empty graph yields zero reduction.
    empty = compute_beacon_pruning({}, [])
    assert isinstance(empty, PruningReport)
    assert empty.reduction_ratio == 0.0

    # Serialization helpers work on the empty report.
    assert empty.to_dict()["reduction_ratio"] == 0.0
    md = empty.to_markdown()
    assert md.startswith("# Beacon Pruning Report")
    assert "Reachable nodes" in md and "_(none)_" in md

    # Edge list input form is accepted and prunes identically.
    as_edges = [("main", "parse"), ("main", "dead"), ("parse", "sink")]
    edge_report = compute_beacon_pruning(as_edges, ["sink"])
    assert edge_report.reachable_nodes == ["main", "parse", "sink"]


def test_coerce_edges_handles_both_forms():
    adj, nodes = _coerce_edges({"a": ["b"], "b": ["a"]})
    assert adj == {"a": {"b"}, "b": {"a"}}
    assert nodes == {"a", "b"}

    adj2, nodes2 = _coerce_edges([("a", "b"), ("b", "a")])
    assert adj2 == {"a": {"b"}, "b": {"a"}}
    assert nodes2 == {"a", "b"}


def test_reverse_bfs_is_cycle_safe():
    # Mutual recursion must not loop forever.
    graph = {"x": ["y"], "y": ["x", "sink"]}
    report = compute_beacon_pruning(graph, ["sink"])
    assert report.reachable_nodes == ["sink", "x", "y"]
    assert report.pruned_nodes == []