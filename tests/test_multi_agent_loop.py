"""Deterministic offline unit tests for multi_agent_loop (M477)."""

from __future__ import annotations

from unittest.mock import MagicMock

from fuzzer_llm.harness_synthesis.multi_agent_loop import (
    TriageSummary,
    default_heuristic_planner,
    run_multi_agent_synthesis,
)
from fuzzer_llm.ingestion.ckg_models import SymbolNode

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_symbol_node() -> SymbolNode:
    """Return a minimal real SymbolNode for testing."""
    return SymbolNode(
        target_id="parser:parse_hdr",
        language="c",
        file_path="src/parser.c",
        abs_path="/repo/src/parser.c",
        name="parse_hdr",
        qualname="parse_hdr",
        kind="function",
        signature="void parse_hdr(char *buf, size_t len)",
        start_line=1,
        end_line=1,
        source_code="void parse_hdr(char *buf, size_t len) {}",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_early_exit_on_round_one_pass():
    """Round 1 passes immediately -> no further rounds, triage never called."""
    coder = MagicMock(return_value="harness code")
    verifier = MagicMock(return_value=(True, ""))
    triage = MagicMock()

    result = run_multi_agent_synthesis(
        _make_symbol_node(),
        coder_fn=coder,
        triage_fn=triage,
        verify_fn=verifier,
        max_rounds=3,
    )

    assert result.passed is True
    assert result.exhausted is False
    assert len(result.rounds) == 1
    triage.assert_not_called()


def test_bounded_repair_succeeds_on_round_two():
    """Verify fails round 1 with missing symbol; triage feeds coder; round 2 passes."""
    fail_triage = TriageSummary(
        error_kind="missing_symbol",
        missing_symbol="parse_hdr",
        minimal_context="parse_hdr missing",
        suggested_fix="include header",
    )

    coder = MagicMock(return_value="harness code")
    verifier = MagicMock(
        side_effect=[
            (False, "undefined reference to parse_hdr"),
            (True, ""),
        ]
    )
    triage = MagicMock(return_value=fail_triage)

    result = run_multi_agent_synthesis(
        _make_symbol_node(),
        coder_fn=coder,
        triage_fn=triage,
        verify_fn=verifier,
        max_rounds=3,
    )

    assert result.passed is True
    assert len(result.rounds) == 2
    assert result.rounds[0].triage is not None
    assert result.rounds[0].triage.missing_symbol == "parse_hdr"


def test_exhausted_after_max_rounds():
    """Verifier always fails -> exhausted after max_rounds."""
    coder = MagicMock(return_value="harness code")
    verifier = MagicMock(
        side_effect=[(False, "compile error") for _ in range(3)]
    )
    triage = MagicMock(
        return_value=TriageSummary(error_kind="compile_error", suggested_fix="fix syntax")
    )

    result = run_multi_agent_synthesis(
        _make_symbol_node(),
        coder_fn=coder,
        triage_fn=triage,
        verify_fn=verifier,
        max_rounds=3,
    )

    assert result.passed is False
    assert result.exhausted is True
    assert len(result.rounds) == 3


def test_default_heuristic_planner_extracts_plan():
    """default_heuristic_planner returns non-empty api_sequence and edge_cases."""
    node = _make_symbol_node()

    plan = default_heuristic_planner(node)

    assert len(plan.api_sequence) > 0
    assert len(plan.edge_cases) > 0