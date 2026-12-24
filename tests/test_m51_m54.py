"""Tests for reachability, repro packager, audit CLI, and diff CLI."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.audit_cmd import audit_command
from fuzzer_llm.cli.diff_cmd import diff_command, diff_runs, format_diff_markdown
from fuzzer_llm.export.repro_packager import (
    verify_bundle_checksums,
    write_bundle_checksums,
    write_reproduce_guide,
)
from fuzzer_llm.export.sarif_exporter import collect_audit_sarif_items, write_sarif_report
from fuzzer_llm.ingestion.reachability import analyze_reachability

REPRODUCE_FILENAME = "reproduce.md"

app = typer.Typer()
app.command()(audit_command)

diff_app = typer.Typer()
diff_app.command()(diff_command)


def _make_symbol(target_id: str, source_code: str) -> SimpleNamespace:
    return SimpleNamespace(
        target_id=target_id,
        source_code=source_code,
        is_exported=True,
        file_path="/src/shared.c",
        qualname=target_id,
    )


def _make_ckg(symbols: list[SimpleNamespace], call_edges: list[dict[str, str]]) -> SimpleNamespace:
    return SimpleNamespace(
        symbols={s.target_id: s for s in symbols},
        call_edges=call_edges,
    )


def test_reachability_cycle(tmp_path: Path) -> None:
    symbols = [
        _make_symbol("main", "def main():\n    if x:\n        helper()\n    return 0"),
        _make_symbol("helper", "def helper():\n    return 1"),
        _make_symbol("worker", "def worker():\n    return 2"),
        _make_symbol("leaf", "def leaf():\n    return 3"),
        _make_symbol("orphan", "def leaf():\n    return 3"),
    ]
    call_edges = [
        {"caller": "main", "callee": "helper"},
        {"caller": "helper", "callee": "worker"},
        {"caller": "worker", "callee": "main"},
        {"caller": "main", "callee": "leaf"},
    ]
    ckg = _make_ckg(symbols, call_edges)
    metrics = analyze_reachability(symbols[0], ckg)

    assert metrics.reachable_count == 3
    assert metrics.max_depth >= 1
    assert metrics.branch_density > 0
    assert "orphan" in metrics.unreached_siblings


def test_repro_packager(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "build.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (bundle / "run.sh").write_text("#!/bin/sh\necho run\n", encoding="utf-8")

    manifest = write_bundle_checksums(bundle)
    assert manifest.exists()
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    assert payload["file_count"] == 2
    assert set(payload["sha256"]) == {"build.sh", "run.sh"}

    ok, errors = verify_bundle_checksums(bundle)
    assert ok is True
    assert errors == []

    (bundle / "run.sh").write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
    ok, errors = verify_bundle_checksums(bundle)
    assert ok is False
    assert any("checksum mismatch" in message for message in errors)

    guide = write_reproduce_guide(bundle, "target-1", "python", "libFuzzer")
    assert guide.exists()
    content = guide.read_text(encoding="utf-8")
    assert REPRODUCE_FILENAME in guide.name
    assert "target-1" in content
    assert "libFuzzer" in content


def test_audit_cmd(tmp_path: Path) -> None:
    run = tmp_path / "run"
    reports = run / "tgt_a" / "reports"
    reports.mkdir(parents=True)
    (run / "metadata_index.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "target_id": "tgt_a",
                        "slug": "tgt_a",
                        "language": "c",
                        "quality_tier": "GOLD",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (reports / "static_checks.json").write_text(
        json.dumps({"error_count": 0, "tier": "gold"}), encoding="utf-8"
    )
    (reports / "quality_score.json").write_text(json.dumps({"score": 0.9}), encoding="utf-8")
    (run / "tgt_a" / "primary_harness.py").write_text("def run():\n    return 0\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(app, [str(run)])
    assert result.exit_code == 0
    assert "Audited 1 target" in result.output

    sarif = run / "report.sarif"
    result = runner.invoke(app, [str(run), "--export-sarif", str(sarif)])
    assert result.exit_code == 0
    assert sarif.exists()
    collect = collect_audit_sarif_items(run)
    assert isinstance(collect, list)
    write_sarif_report(run / "report2.sarif", collect)

    (reports / "static_checks.json").write_text(
        json.dumps({"error_count": 2, "tier": "silver"}), encoding="utf-8"
    )
    result = runner.invoke(app, [str(run), "--fail-on-error"])
    assert result.exit_code == 1

    result = runner.invoke(app, [str(tmp_path / "missing")])
    assert result.exit_code == 2


def test_diff_cmd(tmp_path: Path) -> None:
    run_a = tmp_path / "a"
    run_b = tmp_path / "b"
    run_a.mkdir()
    run_b.mkdir()
    (run_a / "metadata_index.json").write_text(
        json.dumps(
            {
                "targets": {
                    "keep": {"tier": "gold", "score": 0.5},
                    "drop": {"tier": "silver", "score": 0.8},
                }
            }
        ),
        encoding="utf-8",
    )
    (run_b / "metadata_index.json").write_text(
        json.dumps(
            {
                "targets": {
                    "keep": {"tier": "gold", "score": 0.7},
                    "new": {"tier": "bronze", "score": 0.3},
                }
            }
        ),
        encoding="utf-8",
    )

    diff = diff_runs(run_a, run_b)
    assert diff["summary"]["improved"] == 1
    assert diff["summary"]["added"] == 1
    assert diff["summary"]["removed"] == 1
    assert diff["summary"]["unchanged"] == 0

    improved = next(item for item in diff["targets"] if item["target_id"] == "keep")
    assert improved["score_delta"] == 0.2

    markdown = format_diff_markdown(diff)
    assert "Diff Summary" in markdown
    assert "keep" in markdown

    runner = CliRunner()
    result = runner.invoke(diff_app, [str(run_a), str(run_b), "--json"])
    assert result.exit_code == 0
    parsed = json.loads(result.output)
    assert parsed["summary"]["improved"] == 1

    result = runner.invoke(diff_app, [str(tmp_path / "missing"), str(run_b)])
    assert result.exit_code == 2
