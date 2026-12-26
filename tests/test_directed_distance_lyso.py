"""Tests for M481: compute_shared_precondition_scores and group_alarms_by_entry."""

from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph, SymbolNode
from fuzzer_llm.ingestion.directed_distance import compute_shared_precondition_scores
from fuzzer_llm.ingestion.sarif_loader import SarifFinding, group_alarms_by_entry


class TestComputeSharedPreconditionScores:
    """Diamond/shared-precondition graph tests."""

    def test_shared_gate_scores_higher_than_isolated_mid(self):
        # Graph structure:
        #   shared_entry -> shared_gate -> alarm_a
        #   shared_gate -> alarm_b
        #   isolated_entry -> isolated_mid -> alarm_c
        adj = {
            "shared_entry": ["shared_gate"],
            "shared_gate": ["alarm_a", "alarm_b"],
            "isolated_entry": ["isolated_mid"],
            "isolated_mid": ["alarm_c"],
            "alarm_a": [],
            "alarm_b": [],
            "alarm_c": [],
        }

        targets = ["alarm_a", "alarm_b", "alarm_c"]

        scores = compute_shared_precondition_scores(adj, targets)

        # Both shared_gate and isolated_mid are at distance 1 from their targets,
        # but shared_gate reaches 2 alarms while isolated_mid reaches only 1.
        assert scores["shared_gate"] > scores["isolated_mid"]


class TestGroupAlarmsByEntry:
    """CodeKnowledgeGraph + SarifFinding grouping tests."""

    def test_alarms_cluster_under_correct_entry(self):
        # Build a CodeKnowledgeGraph with two exported entries.
        ckg = CodeKnowledgeGraph(src_dir="/tmp/repo")

        helper_a = SymbolNode(
            target_id="helper_a",
            language="python",
            file_path="mod.py",
            abs_path="/tmp/repo/mod.py",
            name="helper_a",
            qualname="helper_a",
            kind="function",
            signature="def helper_a(): ...",
            start_line=1,
            end_line=5,
            source_code="def helper_a(): pass",
        )
        helper_b = SymbolNode(
            target_id="helper_b",
            language="python",
            file_path="mod.py",
            abs_path="/tmp/repo/mod.py",
            name="helper_b",
            qualname="helper_b",
            kind="function",
            signature="def helper_b(): ...",
            start_line=6,
            end_line=10,
            source_code="def helper_b(): pass",
        )
        helper_c = SymbolNode(
            target_id="helper_c",
            language="python",
            file_path="mod.py",
            abs_path="/tmp/repo/mod.py",
            name="helper_c",
            qualname="helper_c",
            kind="function",
            signature="def helper_c(): ...",
            start_line=11,
            end_line=15,
            source_code="def helper_c(): pass",
        )
        parse_entry = SymbolNode(
            target_id="parse_entry",
            language="python",
            file_path="mod.py",
            abs_path="/tmp/repo/mod.py",
            name="parse_entry",
            qualname="parse_entry",
            kind="function",
            signature="def parse_entry(): ...",
            start_line=16,
            end_line=20,
            source_code="def parse_entry(): pass",
        )
        other_entry = SymbolNode(
            target_id="other_entry",
            language="python",
            file_path="mod.py",
            abs_path="/tmp/repo/mod.py",
            name="other_entry",
            qualname="other_entry",
            kind="function",
            signature="def other_entry(): ...",
            start_line=21,
            end_line=25,
            source_code="def other_entry(): pass",
        )

        # Populate symbols dict directly.
        for node in (helper_a, helper_b, helper_c, parse_entry, other_entry):
            ckg.symbols[node.target_id] = node

        # Build call edges: parse_entry calls helper_a and helper_b,
        # other_entry calls helper_c.
        ckg.call_edges = [
            ("parse_entry", "helper_a"),
            ("parse_entry", "helper_b"),
            ("other_entry", "helper_c"),
        ]

        # Create 3 SarifFinding objects matching helpers.
        finding_a = SarifFinding(
            rule_id="R001",
            message="issue in helper_a",
            file_path="mod.py",
            start_line=1,
            level="error",
            boost=1.0,
        )
        finding_b = SarifFinding(
            rule_id="R002",
            message="issue in helper_b",
            file_path="mod.py",
            start_line=6,
            level="error",
            boost=1.0,
        )
        finding_c = SarifFinding(
            rule_id="R003",
            message="issue in helper_c",
            file_path="mod.py",
            start_line=11,
            level="error",
            boost=1.0,
        )

        findings = [finding_a, finding_b, finding_c]

        # Group alarms by entry point.
        groups = group_alarms_by_entry(findings, ckg)

        # helper_a and helper_b's alarms cluster under parse_entry (len == 2).
        assert len(groups["parse_entry"]) == 2

        # helper_c's alarm groups under other_entry (len == 1).
        assert len(groups["other_entry"]) == 1