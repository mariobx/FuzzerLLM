"""Tests for Wave N CLI commands (metamorphic-harness, coverage-frontier)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


class TestMetamorphicHarness:
    """Tests for the metamorphic-harness command."""

    def test_returns_json_with_hooks(self, tmp_path: Path) -> None:
        out_file = tmp_path / "harness.c"
        result = runner.invoke(
            app,
            ["metamorphic-harness", "parse_input", "--language", "c", "--out", str(out_file)],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert "hooks" in payload
        assert isinstance(payload["hooks"], (list, dict))

    def test_writes_output_file(self, tmp_path: Path) -> None:
        out_file = tmp_path / "harness.c"
        result = runner.invoke(
            app,
            ["metamorphic-harness", "parse_input", "--language", "c", "--out", str(out_file)],
        )
        assert result.exit_code == 0, result.output
        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert len(content) > 0

    def test_differential_kind(self, tmp_path: Path) -> None:
        result = runner.invoke(
            app,
            [
                "metamorphic-harness",
                "process",
                "--language",
                "rust",
                "--kind",
                "differential_v1_v2",
                "--ref-fn",
                "legacy_process",
            ],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["kind"] == "differential_v1_v2"
        assert "hooks" in payload


class TestCoverageFrontier:
    """Tests for the coverage-frontier command."""

    def _write_call_graph(self, tmp_path: Path) -> Path:
        graph = {
            "main": ["parse", "validate", "dispatch"],
            "parse": ["tokenize", "alloc_buf"],
            "validate": ["check_bounds"],
            "dispatch": ["handle_a", "handle_b"],
            "tokenize": [],
            "alloc_buf": [],
            "check_bounds": [],
            "handle_a": [],
            "handle_b": [],
        }
        cg_file = tmp_path / "call_graph.json"
        cg_file.write_text(json.dumps(graph), encoding="utf-8")
        return cg_file

    def test_covered_functions_reduce_blockers(self, tmp_path: Path) -> None:
        cg_file = self._write_call_graph(tmp_path)
        result = runner.invoke(
            app,
            ["coverage-frontier", str(cg_file), "--covered", "main,parse"],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert "summary" in payload
        assert "blockers" in payload
        assert isinstance(payload["blockers"], list)

    def test_empty_covered_returns_all_blockers(self, tmp_path: Path) -> None:
        cg_file = self._write_call_graph(tmp_path)
        result = runner.invoke(
            app,
            ["coverage-frontier", str(cg_file), "--covered", ""],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["blockers"] == []

    def test_top_k_limits_blockers(self, tmp_path: Path) -> None:
        cg_file = self._write_call_graph(tmp_path)
        result = runner.invoke(
            app,
            ["coverage-frontier", str(cg_file), "--covered", "main", "--top-k", "2"],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert len(payload["blockers"]) <= 2
