"""CLI tests for Wave L commands: directed-rank, lint-harness, audit-export."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def _write_graph(tmp_path: Path) -> Path:
    graph = {
        "main": ["parse", "handle"],
        "parse": ["sink"],
        "handle": ["sink"],
        "sink": [],
    }
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(graph), encoding="utf-8")
    return path


def _findings(tmp_path: Path, severity: str) -> Path:
    data = [
        {
            "id": "F-001",
            "title": "example finding",
            "severity": severity,
            "description": "example",
            "location": {"file": "src/a.c", "line": 10},
        }
    ]
    path = tmp_path / f"findings_{severity}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


BAD_RUST = """fn fuzz_target(data: &[u8]) {
    let len = data.len();
    let _ = &data[0..len];
}
"""


def test_directed_rank_command(tmp_path: Path) -> None:
    graph_path = _write_graph(tmp_path)
    out_path = tmp_path / "dist.json"
    result = runner.invoke(
        app,
        ["directed-rank", str(graph_path), "--targets", "sink", "--out", str(out_path)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["reachable_count"] >= 1
    assert payload["ranked"]
    assert out_path.is_file()


def test_lint_harness_strict_fails(tmp_path: Path) -> None:
    harness = tmp_path / "bad.rs"
    harness.write_text(BAD_RUST, encoding="utf-8")
    result = runner.invoke(
        app,
        ["lint-harness", str(harness), "--language", "rust", "--strict"],
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    assert payload["error_count"] >= 1


def test_audit_export_fail_gate(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "critical")
    sarif = tmp_path / "out.sarif"
    junit = tmp_path / "out.junit.xml"
    md = tmp_path / "out.md"
    result = runner.invoke(
        app,
        [
            "audit-export",
            str(findings),
            "--sarif",
            str(sarif),
            "--junit",
            str(junit),
            "--md",
            str(md),
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    assert payload["verdict"] == "FAIL"
    assert sarif.is_file() and junit.is_file() and md.is_file()
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "<testsuite" in junit.read_text(encoding="utf-8")


def test_audit_export_pass_gate(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "low")
    result = runner.invoke(
        app,
        ["audit-export", str(findings), "--fail-on", "high"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["verdict"] == "PASS"
