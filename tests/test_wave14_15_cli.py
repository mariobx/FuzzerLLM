"""End-to-end CLI tests for Wave 14–16 commands."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. grade-harness
# ---------------------------------------------------------------------------


def test_grade_harness_cli(tmp_path: Path) -> None:
    """grade-harness with --json returns exit 0 and valid JSON with score/grade."""
    harness = tmp_path / "h.c"
    harness.write_text(
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    if (size > 100) return 0;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["grade-harness", str(harness), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "total_score" in payload
    assert "grade" in payload


# ---------------------------------------------------------------------------
# 2. seed-bank
# ---------------------------------------------------------------------------


def test_seed_bank_cli(tmp_path: Path) -> None:
    """seed-bank with --formats writes files; without --formats/--detect exits 2."""
    out_dir = tmp_path / "seeds"
    result = runner.invoke(
        app,
        ["seed-bank", "--formats", "png,zip", "--out", str(out_dir), "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "written" in payload
    for p in payload["written"]:
        assert Path(p).is_file(), f"Expected file {p} to exist"

    # Missing both --formats and --detect -> exit code 2
    result2 = runner.invoke(app, ["seed-bank"])
    assert result2.exit_code == 2, result2.output


# ---------------------------------------------------------------------------
# 3. campaign-health and compare-db
# ---------------------------------------------------------------------------


def _create_campaign_db(path: Path, rows: list[tuple]) -> None:
    """Create a SQLite DB with telemetry_snapshots and crashes tables."""
    conn = sqlite3.connect(str(path))
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE telemetry_snapshots ("
        "campaign_id TEXT, worker_id TEXT, elapsed_secs REAL, "
        "total_execs INTEGER, execs_per_sec REAL, "
        "cov_edges INTEGER, cov_features INTEGER, "
        "corpus_count INTEGER, rss_mb REAL)"
    )
    cur.execute(
        "CREATE TABLE crashes ("
        "id TEXT, campaign_id TEXT, worker_id TEXT, "
        "dedup_hash TEXT, error_kind TEXT, top_frame TEXT, raw_stderr TEXT)"
    )
    cur.executemany(
        "INSERT INTO telemetry_snapshots VALUES (?,?,?,?,?,?,?,?,?)", rows
    )
    conn.commit()
    conn.close()


def test_campaign_health_and_compare_db_cli(tmp_path: Path) -> None:
    """campaign-health and compare-db produce valid JSON with expected keys."""
    db1 = tmp_path / "db1.sqlite3"
    db2 = tmp_path / "db2.sqlite3"

    rows1 = [
        ("camp1", "w1", 10.0, 5000, 500.0, 120, 30, 42, 100.0),
        ("camp1", "w2", 20.0, 8000, 400.0, 150, 35, 50, 120.0),
        ("camp1", "w3", 30.0, 6000, 300.0, 130, 32, 44, 110.0),
        ("camp1", "w4", 40.0, 7000, 350.0, 140, 34, 48, 130.0),
    ]
    rows2 = [
        ("camp1", "w1", 10.0, 6000, 600.0, 180, 40, 45, 105.0),
        ("camp1", "w2", 20.0, 9000, 500.0, 200, 45, 55, 125.0),
        ("camp1", "w3", 30.0, 7000, 400.0, 190, 42, 50, 115.0),
        ("camp1", "w4", 40.0, 8000, 450.0, 210, 48, 60, 135.0),
    ]
    _create_campaign_db(db1, rows1)
    _create_campaign_db(db2, rows2)

    # Insert 1 crash row in each DB
    for db in (db1, db2):
        conn = sqlite3.connect(str(db))
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO crashes VALUES (?,?,?,?,?,?,?)",
            ("crash1", "camp1", "w1", "hash1", "segfault", "parse", "stderr"),
        )
        conn.commit()
        conn.close()

    # campaign-health
    result = runner.invoke(app, ["campaign-health", str(db1), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "efficiency_score" in payload
    assert "status" in payload

    # compare-db
    result2 = runner.invoke(
        app,
        [
            "compare-db",
            str(db1),
            str(db2),
            "--baseline-label", "before",
            "--candidate-label", "after",
            "--json",
        ],
    )
    assert result2.exit_code == 0, result2.output
    payload2 = json.loads(result2.output)
    assert "verdict" in payload2
    assert "edges_delta" in payload2


# ---------------------------------------------------------------------------
# 4. minimize-corpus (offline + danger gate)
# ---------------------------------------------------------------------------


def test_minimize_corpus_cli_offline_and_danger_gate(tmp_path: Path) -> None:
    """Offline minimization deduplicates; --binary without danger flag exits 2."""
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    out_dir = tmp_path / "out"
    out_dir2 = tmp_path / "out2"

    # 3 unique + 3 duplicates = 6 seeds
    unique = [b"alpha", b"beta", b"gamma"]
    for i, content in enumerate(unique):
        (in_dir / f"seed_{i}.bin").write_bytes(content)
    for i, content in enumerate(unique):
        (in_dir / f"dup_{i}.bin").write_bytes(content)

    # Offline minimization
    result = runner.invoke(
        app,
        ["minimize-corpus", str(in_dir), str(out_dir), "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    seeds_after = payload.get("seeds_after", payload.get("after", None))
    assert seeds_after is not None
    assert seeds_after <= 3, f"Expected <= 3 seeds after minimization, got {seeds_after}"

    # --binary without --dangerously-execute-created-code -> exit 2
    fake_binary = tmp_path / "fake"
    fake_binary.write_bytes(b"")
    result2 = runner.invoke(
        app,
        [
            "minimize-corpus",
            str(in_dir),
            str(out_dir2),
            "--binary",
            str(fake_binary),
        ],
    )
    assert result2.exit_code == 2, result2.output


# ---------------------------------------------------------------------------
# 5. readiness, synth-regression, cov-feedback
# ---------------------------------------------------------------------------


def test_readiness_and_synth_regression_and_cov_feedback_cli(tmp_path: Path) -> None:
    """readiness, synth-regression, and cov-feedback all produce valid JSON."""
    # --- readiness ---
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "parser.c").write_text(
        "#include <stdio.h>\n"
        "int parse(const char *s) { return 0; }\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["readiness", str(repo), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "readiness_score" in payload

    # --- synth-regression ---
    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"CRASH!")
    reg_out = tmp_path / "reg"
    result2 = runner.invoke(
        app,
        [
            "synth-regression",
            str(pov),
            "--crash-id", "c1",
            "--error-kind", "segfault",
            "--target-func", "parse",
            "--lang", "c",
            "--out", str(reg_out),
            "--json",
        ],
    )
    assert result2.exit_code == 0, result2.output
    payload2 = json.loads(result2.output)
    assert "written" in payload2
    assert Path(payload2["written"]).is_file()

    # --- cov-feedback ---
    target_c = tmp_path / "target.c"
    target_c.write_text(
        "int add(int a, int b) { return a + b; }\n"
        "int sub(int a, int b) { return a - b; }\n",
        encoding="utf-8",
    )
    cov_json = tmp_path / "cov.json"
    cov_data = {
        "data": [
            {
                "files": [
                    {
                        "filename": str(target_c.resolve()),
                        "segments": [
                            [1, 1, 5, True, True, False],
                            [2, 1, 0, True, True, False],
                        ],
                    }
                ]
            }
        ]
    }
    cov_json.write_text(json.dumps(cov_data), encoding="utf-8")

    result3 = runner.invoke(
        app,
        ["cov-feedback", str(target_c), str(cov_json), "--json"],
    )
    assert result3.exit_code == 0, result3.output
    payload3 = json.loads(result3.output)
    assert "gaps" in payload3
