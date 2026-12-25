"""Tests for Wave 19 CLIs in `src/fuzzer_llm/cli/ops_extra_cmd.py`."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def _write(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)


def test_profile_corpus_cli_json_and_markdown(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    _write(corpus / "a.bin", b"hello world")
    _write(corpus / "b.bin", b"another seed")
    _write(corpus / "c.bin", b"hello world")  # duplicate of a.bin
    _write(corpus / "d.bin", bytes(range(256)) * 4)  # high entropy

    result = runner.invoke(app, ["profile-corpus", str(corpus), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["seed_count"] == 4
    assert "mean_shannon_entropy" in payload

    result_md = runner.invoke(app, ["profile-corpus", str(corpus)])
    assert result_md.exit_code == 0, result_md.output
    assert "#" in result_md.output or "Corpus" in result_md.output


def test_pr_surface_cli_detects_sink(tmp_path: Path) -> None:
    diff_file = tmp_path / "change.diff"
    diff_text = (
        "diff --git a/parser.c b/parser.c\n"
        "index 1111111..2222222 100644\n"
        "--- a/parser.c\n"
        "+++ b/parser.c\n"
        "@@ -10,6 +10,7 @@ void parse_input(const char *data, size_t len) {\n"
        "     char buf[256];\n"
        "     /* existing code */\n"
        "+    memcpy(buf, data, len);\n"
        "     process(buf);\n"
        "}\n"
    )
    _write(diff_file, diff_text)

    result = runner.invoke(app, ["pr-surface", str(diff_file), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "files_changed" in payload
    assert payload["files_changed"] >= 1
    hotspots = payload.get("hotspots", [])
    assert any("memcpy" in str(h) for h in hotspots)


def test_bandit_plan_cli(tmp_path: Path) -> None:
    targets = [
        {
            "target_id": "high_gain",
            "current_cores": 2,
            "execs_total": 100000,
            "execs_per_sec": 5000.0,
            "cov_edges": 5000,
            "recent_edge_gain": 500,
            "plateau_secs": 10.0,
            "crashes_found": 0,
            "static_roi_score": 1.0,
            "pulls": 1,
        },
        {
            "target_id": "stalled_target",
            "current_cores": 2,
            "execs_total": 100000,
            "execs_per_sec": 5000.0,
            "cov_edges": 5000,
            "recent_edge_gain": 5,
            "plateau_secs": 3600.0,
            "crashes_found": 0,
            "static_roi_score": 0.5,
            "pulls": 1,
        },
    ]
    targets_json = tmp_path / "targets.json"
    _write(targets_json, json.dumps(targets))

    result = runner.invoke(
        app,
        ["bandit-plan", str(targets_json), "--total-cores", "8", "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["total_cores"] == 8
    decisions = payload["decisions"]
    assert sum(d["recommended_cores"] for d in decisions) == 8


def test_bisect_crash_cli_offline_plan_and_live_security_gate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
        )

    _git("init", "-q")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test")

    _write(repo / "bug.c", "int main(void) { return 0; }\n")
    _git("add", "bug.c")
    _git("commit", "-q", "-m", "initial")
    c1 = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True
    ).stdout.decode().strip()

    _write(repo / "bug.c", "int main(void) { return 1; }\n")
    _git("add", "bug.c")
    _git("commit", "-q", "-m", "introduce bug")
    c2 = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True
    ).stdout.decode().strip()

    pov = tmp_path / "pov.bin"
    _write(pov, b"\x00\x01\x02\x03")

    result = runner.invoke(
        app,
        [
            "bisect-crash",
            str(repo),
            "--good-ref", c1,
            "--bad-ref", c2,
            "--source-file", "bug.c",
            "--pov-file", str(pov),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "plan" in payload or "steps" in payload or "commits" in payload

    result_live = runner.invoke(
        app,
        [
            "bisect-crash",
            str(repo),
            "--good-ref", c1,
            "--bad-ref", c2,
            "--source-file", "bug.c",
            "--pov-file", str(pov),
            "--live",
            "--json",
        ],
    )
    assert result_live.exit_code != 0
    assert "--dangerously-execute-created-code" in result_live.output


def test_cov_velocity_and_merge_cov_clis(tmp_path: Path) -> None:
    samples = [
        {"elapsed_secs": 10.0, "total_execs": 1000, "cov_edges": 100},
        {"elapsed_secs": 20.0, "total_execs": 2000, "cov_edges": 120},
        {"elapsed_secs": 30.0, "total_execs": 3000, "cov_edges": 150},
        {"elapsed_secs": 40.0, "total_execs": 4000, "cov_edges": 190},
        {"elapsed_secs": 50.0, "total_execs": 5000, "cov_edges": 240},
    ]
    samples_json = tmp_path / "samples.json"
    _write(samples_json, json.dumps(samples))

    result = runner.invoke(app, ["cov-velocity", str(samples_json), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "recommendation" in payload

    lane_a = tmp_path / "lane_a.info"
    lane_b = tmp_path / "lane_b.info"
    _write(
        lane_a,
        "SF:src/a.c\nDA:1,1\nDA:2,1\nDA:3,0\nLF:3\nLH:2\nBRF:0\nBRH:0\nend_of_record\n",
    )
    _write(
        lane_b,
        "SF:src/b.c\nDA:1,1\nDA:2,0\nDA:3,1\nLF:3\nLH:2\nBRF:0\nBRH:0\nend_of_record\n",
    )

    result_merge = runner.invoke(
        app, ["merge-cov", str(lane_a), str(lane_b), "--json"]
    )
    assert result_merge.exit_code == 0, result_merge.output
    payload_merge = json.loads(result_merge.output)
    assert "union_covered_count" in payload_merge
    assert "attributions" in payload_merge
