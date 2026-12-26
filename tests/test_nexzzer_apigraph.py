"""Deterministic offline unit tests for M489 – NEXZZER dynamic APIGraph."""

import json

from fuzzer_llm.ingestion.api_contract_miner import (
    mine_api_contracts_from_source,
)
from fuzzer_llm.ingestion.stateful_graph import (
    ApiGraph,
    ApiSequence,
)

# ---------------------------------------------------------------------------
# Helper: seed an ApiGraph from a ContractMiningReport's lifecycle pairs
# ---------------------------------------------------------------------------

def seed_api_graph_from_contracts(report):
    """Build an ApiGraph from a ContractMiningReport's lifecycle pairs."""
    g = ApiGraph()
    for pair in report.lifecycle_pairs:
        # Discover attribute names dynamically so we are resilient to renames
        init_attr = None
        free_attr = None
        for attr_name in dir(pair):
            if attr_name.startswith("_"):
                continue
            lower = attr_name.lower()
            val = getattr(pair, attr_name)
            if not isinstance(val, str):
                continue
            if any(kw in lower for kw in ("init", "create", "open", "new")):
                init_attr = attr_name
            elif any(kw in lower for kw in ("free", "destroy", "close", "cleanup", "deinit")):
                free_attr = attr_name

        if init_attr and free_attr:
            g.add_edge(getattr(pair, init_attr), getattr(pair, free_attr))

    return g


# ---------------------------------------------------------------------------
# Test 1 – sequence-based graph with execution feedback
# ---------------------------------------------------------------------------

def test_apigraph_from_sequences_and_feedback_evolution():
    seq = ApiSequence(
        container="Session",
        init_methods=["Session.open"],
        mutator_methods=["Session.write"],
        query_methods=["Session.read"],
        cleanup_methods=["Session.close"],
    )
    g = ApiGraph.from_sequences([seq])

    # 3 valid deep runs
    for _ in range(3):
        g.record_execution(
            ["Session.open", "Session.write", "Session.read", "Session.close"],
            crashed=False,
        )

    # 3 misuse crashes (close called first, then write)
    for _ in range(3):
        g.record_execution(
            ["Session.close", "Session.write"],
            crashed=True,
            is_api_misuse=True,
        )

    # --- Session.open → top-ranked next call is Session.write ---------------
    next_from_open = g.valid_next_calls("Session.open")
    assert len(next_from_open) > 0, "Expected valid next calls after Session.open"
    assert next_from_open[0] == "Session.write", (
        f"Expected Session.write as top-ranked, got {next_from_open}"
    )

    edge = g.get_edge("Session.open", "Session.write")
    assert edge is not None, "Edge Session.open→Session.write must exist"
    assert edge.weight > 1.0, (
        f"Weight should be higher than initial 1.0 after valid runs, got {edge.weight}"
    )

    # --- Session.close → Session.write excluded / pruned --------------------
    next_from_close = g.valid_next_calls("Session.close")
    assert "Session.write" not in next_from_close, (
        "Session.write should be excluded from valid_next_calls(Session.close) "
        f"due to low misuse weight; got {next_from_close}"
    )

    removed = g.prune_misuse_edges()
    assert isinstance(removed, int) and removed >= 0

    # After pruning the edge must still not appear
    next_from_close_after = g.valid_next_calls("Session.close")
    assert "Session.write" not in next_from_close_after

    # --- to_dict returns JSON-serialisable structure ------------------------
    d = g.to_dict()
    assert isinstance(d, dict)
    assert "nodes" in d and "edges" in d
    json.dumps(d)  # must not raise


# ---------------------------------------------------------------------------
# Test 2 – contract mining wires lifecycle pairs into the graph
# ---------------------------------------------------------------------------

def test_seed_api_graph_from_contracts_wires_lifecycle_pairs():
    c_source = """\
#include <stdlib.h>
#include <string.h>

typedef struct { char *buf; size_t len; } DB;

DB *db_init(void) {
    if (!ptr) return NULL;
    DB *db = malloc(sizeof(DB));
    return db;
}

int db_query(DB *db, const char *key) {
    if (!db) return -1;
    if (strlen(key) == 0) return -1;
    return 0;
}

void db_free(DB *db) {
    if (!db) return;
    free(db->buf);
    free(db);
}
"""

    report = mine_api_contracts_from_source(
        c_source, language="c", file_path="test_db.c"
    )

    assert len(report.lifecycle_pairs) >= 1, (
        "Expected at least one lifecycle pair from the C snippet"
    )

    g = seed_api_graph_from_contracts(report)

    # Collect all possible init names the miner may have extracted
    pair = report.lifecycle_pairs[0]
    init_name = None
    for attr_name in dir(pair):
        if attr_name.startswith("_"):
            continue
        val = getattr(pair, attr_name)
        if isinstance(val, str) and "init" in attr_name.lower():
            init_name = val
            break

    assert init_name is not None, (
        f"Could not find an init-method attribute on LifecyclePair; "
        f"attributes: {[a for a in dir(pair) if not a.startswith('_')]}"
    )

    next_calls = g.valid_next_calls(init_name)
    assert len(next_calls) >= 1, (
        f"Expected at least one valid next call from '{init_name}', got {next_calls}"
    )