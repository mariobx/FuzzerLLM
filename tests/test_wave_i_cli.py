"""Deterministic offline tests for the 5 Wave I CLI commands.

Each command is registered on a fresh ``typer.Typer()`` via
``register_wave_i_cmds`` before being invoked with Typer's ``CliRunner``.
The tests assert exit codes and key content of the JSON output without any
network access.
"""
from __future__ import annotations

import ast
import json

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app as app_module  # noqa: F401  (reference target)
from fuzzer_llm.cli.wave_i_cmd import register_wave_i_cmds

runner = CliRunner()


def _fresh_app() -> typer.Typer:
    app = typer.Typer()
    register_wave_i_cmds(app)
    return app


def test_cli_advisor():
    app = _fresh_app()
    result = runner.invoke(app, ["advisor", "t1", "--stalled", "5", "--blockers", "magic_bytes"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "z3_smt_solve" in json.dumps(payload)


def test_cli_score_crash():
    app = _fresh_app()
    result = runner.invoke(
        app,
        ["score-crash", "ERROR: AddressSanitizer: heap-use-after-free", "--sarif"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "CWE-416" in json.dumps(payload)


def test_cli_codec_oracle():
    app = _fresh_app()
    result = runner.invoke(app, ["codec-oracle", "parse_pkt", "--kind", "round_trip", "--language", "python"])
    assert result.exit_code == 0, result.output
    # The output must be syntactically valid Python source.
    ast.parse(result.output)


def test_cli_dict_bundle(tmp_path):
    app = _fresh_app()
    c_file = tmp_path / "demo.c"
    c_file.write_text(
        'int main(void) {\n'
        '    char buf[16];\n'
        '    int hit = memcmp(buf, "MAGIC_HDR", 9);\n'
        "    return hit;\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "bundle"
    out_dir.mkdir()
    result = runner.invoke(
        app,
        ["dict-bundle", str(out_dir), str(c_file), "--target-name", "demo"],
    )
    assert result.exit_code == 0, result.output
    dicts = list(out_dir.glob("*.dict"))
    assert dicts, f"No .dict file created in {out_dir}. Output: {result.output}"


def test_cli_roi_fusion(tmp_path):
    app = _fresh_app()
    marker = tmp_path / "marker.txt"
    marker.write_text("wave-i\n")
    result = runner.invoke(app, ["roi-fusion", str(tmp_path)])
    assert result.exit_code == 0, result.output
    # ROI fusion emits machine-readable JSON describing the fused regions.
    json.loads(result.output)