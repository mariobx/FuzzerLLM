"""Wave 25 CLI tests: concolic-solve, cmin-set-cover, verify-c-patch, seed-lineage, stat-compare, coverage-ceiling, campaign-report."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_concolic_solve_cli(tmp_path: Path) -> None:
    cpath = tmp_path / "constraints.json"
    seed_out = tmp_path / "seed.bin"
    cpath.write_text(
        json.dumps(
            [
                {"kind": "magic_bytes", "offset": 0, "value": "CRC!"},
                {"kind": "crc32_be", "offset": 16, "span_start": 0, "span_end": 16},
            ]
        ),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        [
            "concolic-solve",
            "--constraints-json",
            str(cpath),
            "--base-length",
            "20",
            "--out-seed",
            str(seed_out),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["satisfiable"] is True
    assert seed_out.exists()
    payload = seed_out.read_bytes()
    assert len(payload) == 20
    assert payload[:4] == b"CRC!"


def test_cmin_set_cover_cli(tmp_path: Path) -> None:
    ppath = tmp_path / "profiles.json"
    ppath.write_text(
        json.dumps(
            [
                {
                    "seed_id": "s1",
                    "size_bytes": 10,
                    "covered_edges": ["e1", "e2"],
                    "exec_time_us": 100.0,
                },
                {
                    "seed_id": "s2",
                    "size_bytes": 12,
                    "covered_edges": ["e2", "e3"],
                    "exec_time_us": 110.0,
                },
                {
                    "seed_id": "s3",
                    "size_bytes": 5000,
                    "covered_edges": ["e1", "e2", "e3"],
                    "exec_time_us": 900.0,
                },
            ]
        ),
        encoding="utf-8",
    )
    res = runner.invoke(app, ["cmin-set-cover", "--profiles-json", str(ppath), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["coverage_retention_pct"] == 100.0
    assert data["pruned_seeds"] >= 1


def test_verify_c_patch_cli_refuses_without_danger_flag(tmp_path: Path) -> None:
    pre = tmp_path / "pre.c"
    post = tmp_path / "post.c"
    poc = tmp_path / "poc.bin"
    pre.write_text("int main(void){return 0;}\n", encoding="utf-8")
    post.write_text("int main(void){return 0;}\n", encoding="utf-8")
    poc.write_bytes(b"\x00\x01\x02")
    res = runner.invoke(
        app,
        [
            "verify-c-patch",
            "--pre-patch",
            str(pre),
            "--post-patch",
            str(post),
            "--poc-seed",
            str(poc),
        ],
    )
    assert res.exit_code == 2, res.output
    assert "--dangerously-execute-created-code" in res.output


def test_seed_lineage_cli(tmp_path: Path) -> None:
    p = tmp_path / "lineage.json"
    p.write_text(
        json.dumps(
            [
                {
                    "seed_id": "r1",
                    "parent_id": None,
                    "operator": "initial",
                    "new_edges": 5,
                    "is_crash": False,
                    "size_bytes": 10,
                },
                {
                    "seed_id": "c1",
                    "parent_id": "r1",
                    "operator": "mutate",
                    "new_edges": 3,
                    "is_crash": False,
                    "size_bytes": 12,
                },
                {
                    "seed_id": "crash1",
                    "parent_id": "c1",
                    "operator": "mutate",
                    "new_edges": 1,
                    "is_crash": True,
                    "size_bytes": 14,
                },
            ]
        ),
        encoding="utf-8",
    )
    res_json = runner.invoke(app, ["seed-lineage", "--nodes-json", str(p), "--json"])
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    assert data["most_productive_root"] == "r1"
    assert data["crash_count"] == 1

    res_mermaid = runner.invoke(app, ["seed-lineage", "--nodes-json", str(p), "--mermaid"])
    assert res_mermaid.exit_code == 0, res_mermaid.output
    assert "flowchart TD" in res_mermaid.output


def test_stat_compare_cli(tmp_path: Path) -> None:
    p = tmp_path / "trials.json"
    p.write_text(
        json.dumps(
            {
                "benchmark": "libpng",
                "fuzzer_a": "fuzzerllm",
                "scores_a": [500, 510, 520, 530, 540],
                "fuzzer_b": "baseline",
                "scores_b": [100, 105, 110, 115, 120],
            }
        ),
        encoding="utf-8",
    )
    res = runner.invoke(app, ["stat-compare", "--trials-json", str(p), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["statistically_significant"] is True
    assert data["winner"] == "fuzzerllm"


def test_coverage_ceiling_cli(tmp_path: Path) -> None:
    cpath = tmp_path / "target.c"
    cpath.write_text(
        "int f(int x) {\n"
        "  if (x > 0) {\n"
        "    while (x > 0) {\n"
        "      x--;\n"
        "    }\n"
        "    return 1;\n"
        "  }\n"
        "  switch (x) {\n"
        "    case 1: return 2;\n"
        "    case 2: return 3;\n"
        "    default: return 4;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    res = runner.invoke(
        app, ["coverage-ceiling", "--target-path", str(tmp_path), "--json"]
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["files_analyzed"] == 1
    assert data["total_estimated_edges"] >= 1


def test_campaign_report_cli(tmp_path: Path) -> None:
    inp = tmp_path / "campaign.json"
    out = tmp_path / "report_out"
    out.mkdir()
    inp.write_text(
        json.dumps(
            {
                "campaign_name": "demo",
                "sla_verdict": "PASS",
                "total_execs": 100,
                "peak_edges": 25,
                "corpus_size": 5,
                "duration_secs": 10.0,
                "findings": [],
                "recommendations": ["keep going"],
            }
        ),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        [
            "campaign-report",
            "--input-json",
            str(inp),
            "--out-dir",
            str(out),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["campaign_name"] == "demo"
    assert (out / "campaign_report.html").is_file()
