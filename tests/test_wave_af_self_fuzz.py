"""M734: Real in-process parser self-fuzzing & CLI verification tests."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.verification.parser_self_fuzzer import (
    MUTATION_KINDS,
    mutate_payload,
    run_parser_self_fuzz,
)


def test_self_fuzz_survives_200_adversarial_payloads() -> None:
    """Run 200 iterations and verify scorecard structure."""
    scorecard = run_parser_self_fuzz(iterations=200)
    assert scorecard.total_executions >= 200
    assert len(scorecard.parsers_tested) >= 5
    assert isinstance(scorecard.to_dict(), dict)
    assert scorecard.unhandled_crashes == 0


def test_mutate_payload_covers_all_mutation_kinds() -> None:
    """Every mutation kind yields non-empty deterministic payloads."""
    for kind in MUTATION_KINDS:
        p0 = mutate_payload(0, kind)
        assert len(p0) > 0, f"Empty payload for {kind}"
        assert mutate_payload(7, kind) == mutate_payload(7, kind), (
            f"Non-deterministic for {kind}"
        )


def test_cli_self_fuzz_parsers_json_output() -> None:
    """CLI self-fuzz-parsers --json produces valid scorecard JSON."""
    runner = CliRunner()
    result = runner.invoke(app, ["self-fuzz-parsers", "--iterations", "20", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["unhandled_crashes"] == 0
    assert payload["total_executions"] >= 20