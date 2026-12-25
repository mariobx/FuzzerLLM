"""Tests for `fuzzer_llm.cli.doctor_cmd` deep mode and JSON output."""

from __future__ import annotations

import json
from typing import Any

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.cli.doctor_cmd import run_doctor_checks


def test_run_doctor_checks_deep_mode() -> None:
    """Deep mode adds bwrap, clang, and arena binary checks."""
    report: dict[str, Any] = run_doctor_checks(deep=True)

    assert "ok" in report
    assert "checks" in report
    assert isinstance(report["checks"], list)

    check_names = {c["name"] for c in report["checks"]}
    assert "bwrap_sandbox_live" in check_names
    assert "clang_libfuzzer_toolchain" in check_names
    assert "arena_binary_version" in check_names

    # Every check must be JSON-serializable.
    json.dumps(report)


def test_doctor_cli_json_and_deep_flags() -> None:
    """CLI `doctor --deep --json` emits valid JSON with >= 10 checks."""
    runner = CliRunner()
    result = runner.invoke(app, ["doctor", "--deep", "--json"])

    # The command may exit non-zero when checks fail; that is expected.
    assert result.exit_code in (0, 1)

    data: dict[str, Any] = json.loads(result.stdout)
    assert "ok" in data
    assert isinstance(data["checks"], list)
    assert len(data["checks"]) >= 10

    # Help output must document both flags.
    help_result = runner.invoke(app, ["doctor", "--help"])
    assert help_result.exit_code == 0
    assert "--deep" in help_result.stdout
    assert "--json" in help_result.stdout
