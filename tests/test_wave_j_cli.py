"""Tests for wave_j_cmd CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_j_cmd import register_wave_j_cmds

runner = CliRunner()


def _app() -> typer.Typer:
    app = typer.Typer()
    register_wave_j_cmds(app)
    return app


def test_grade_harness_json(tmp_path: Path) -> None:
    harness = tmp_path / "harness.c"
    harness.write_text(
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 4) return 0;\n"
        "  char buf[16];\n"
        "  memcpy(buf, data, size < 16 ? size : 16);\n"
        "  return 0;\n}\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        _app(), ["grade-harness", str(harness), "--language", "c", "--json"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["total_score"] >= 70


def test_export_repro_creates_files(tmp_path: Path) -> None:
    result = runner.invoke(
        _app(),
        [
            "export-repro",
            "c1",
            "--target",
            "parser",
            "--signature",
            "heap-buffer-overflow",
            "--out-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "c1" / "checksums.json").is_file()
    assert (tmp_path / "c1" / "finding.sarif.json").is_file()


def test_cov_delta_pass_exit_zero(tmp_path: Path) -> None:
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            [{"file_path": "a.c", "lines_covered": 10, "lines_total": 20}]
        ),
        encoding="utf-8",
    )
    cand = tmp_path / "cand.json"
    cand.write_text(
        json.dumps(
            [{"file_path": "a.c", "lines_covered": 14, "lines_total": 20}]
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        _app(), ["cov-delta", str(base), str(cand), "--fail-on-regress"]
    )
    assert result.exit_code == 0, result.output


def test_cov_delta_regression_exit_one(tmp_path: Path) -> None:
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            [{"file_path": "a.c", "lines_covered": 15, "lines_total": 20}]
        ),
        encoding="utf-8",
    )
    cand = tmp_path / "cand.json"
    cand.write_text(
        json.dumps(
            [{"file_path": "a.c", "lines_covered": 8, "lines_total": 20}]
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        _app(), ["cov-delta", str(base), str(cand), "--fail-on-regress"]
    )
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report["verdict"] == "regress"


def test_cfg_seeds_generate(tmp_path: Path) -> None:
    grammar = tmp_path / "grammar.json"
    grammar.write_text(
        json.dumps(
            {"<start>": ["<expr>"], "<expr>": ["<term>", "<expr> + <term>", "<expr> * <term>"], "<term>": ["1", "x", "y"]}
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        _app(),
        ["cfg-seeds", str(grammar), "--count", "8", "--seed", "7"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["count"] == 8
    assert len(payload["seeds_utf8"]) == 8