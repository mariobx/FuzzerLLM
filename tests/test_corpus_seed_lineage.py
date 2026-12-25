import json

from fuzzer_llm.verification.corpus_seed_lineage import (
    SeedLineageNode,
    analyze_seed_lineage,
)


def test_lineage_attribution_crash_chains_and_mermaid():
    # Build a 5-node DAG with 2 roots (r1, r2)
    # r1 (5) -> c1 (12, havoc) -> crash_1 (3, custom_mutator, crash=True)
    # r2 (2) -> c2 (1, bitflip)
    nodes = [
        SeedLineageNode(seed_id="r1", parent_id=None, operator="initial", new_edges=5),
        SeedLineageNode(seed_id="c1", parent_id="r1", operator="havoc", new_edges=12),
        SeedLineageNode(
            seed_id="crash_1",
            parent_id="c1",
            operator="custom_mutator",
            new_edges=3,
            is_crash=True,
        ),
        SeedLineageNode(seed_id="r2", parent_id=None, operator="initial", new_edges=2),
        SeedLineageNode(seed_id="c2", parent_id="r2", operator="bitflip", new_edges=1),
    ]

    rep = analyze_seed_lineage(nodes)

    # Assertions for general stats
    assert rep.total_seeds == 5
    assert rep.root_count == 2
    assert rep.crash_count == 1
    assert rep.max_depth >= 3  # r1 -> c1 -> crash_1 is depth 3

    # Assertions for productivity and attribution
    # r1 subtree edges: 5 (r1) + 12 (c1) + 3 (crash_1) = 20
    # r2 subtree edges: 2 (r2) + 1 (c2) = 3
    assert rep.most_productive_root == "r1"
    assert rep.root_edge_attribution["r1"] == 20
    assert rep.root_edge_attribution["r2"] == 3

    # Assertions for crash chains
    assert rep.crash_chains["crash_1"] == ["r1", "c1", "crash_1"]

    # Assertions for serialization
    assert "flowchart TD" in rep.to_mermaid()
    assert json.dumps(rep.to_dict()) is not None


def test_cyclic_and_broken_parents_never_infinite_loop():
    # Build cycle a -> b -> a plus orphan c -> nonexistent
    nodes = [
        SeedLineageNode(seed_id="a", parent_id="b", operator="initial", new_edges=1),
        SeedLineageNode(seed_id="b", parent_id="a", operator="initial", new_edges=1),
        SeedLineageNode(seed_id="c", parent_id="nonexistent", operator="initial", new_edges=1),
    ]

    # Should return cleanly without infinite recursion
    rep = analyze_seed_lineage(nodes)
    assert rep.total_seeds == 3
    assert "flowchart TD" in rep.to_mermaid()


def test_empty_nodes_returns_zero_report():
    rep = analyze_seed_lineage([])
    assert rep.total_seeds == 0
    assert rep.most_productive_root is None
    assert rep.max_depth == 0
