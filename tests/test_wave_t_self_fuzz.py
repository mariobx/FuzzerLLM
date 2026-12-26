"""M643: Wave T Self-Fuzz v11 + E2E Integration Tests.

Pure-stdlib, fully offline, deterministic (seeded RNG) pytest suite exercising:

* ``generate_regression_test`` / ``write_regression_test`` with adversarial inputs
* ``compare_campaign_snapshots`` decision matrix and read-only ``compare_campaign_dbs``
* CLI round-trips via ``typer.testing.CliRunner``
* ``seed_demo_arena_db.py`` coverage snapshot schema and React anti-patterns

No ``__main__`` block, zero em/en dashes.
"""

from __future__ import annotations

import ast
import json
import random
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


def _seed_demo_db(tmp_path: Path) -> Path:
    """Run the demo seeding script and return the seeded SQLite DB path."""

    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "seed_demo_arena_db.py"),
            str(tmp_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    db_path = tmp_path / "arena_demo.db"
    assert db_path.is_file(), f"expected seeded DB at {db_path}"
    return db_path


def test_regression_test_gen_self_fuzz_and_sanitization(tmp_path: Path) -> None:
    """Fuzz ``generate_regression_test`` with 60 adversarial inputs."""

    from fuzzer_llm.verification.regression_test_gen import (
        generate_regression_test,
        write_regression_test,
    )

    rng = random.Random(20261226)
    languages = ["python", "rust", "c"]
    malicious_crash_ids = [
        "../../etc/passwd",
        "c1\nimport os",
        "123-bad!!",
        "",
    ]
    payload_sizes = [0, 1, 64, 8000]

    generated = []
    for i in range(60):
        lang = languages[i % len(languages)]
        crash_id = malicious_crash_ids[i % len(malicious_crash_ids)]
        size = payload_sizes[i % len(payload_sizes)]
        payload = bytes(rng.getrandbits(8) for _ in range(size))
        crash = {
            "id": crash_id,
            "target_id": f"target-{i}",
            "error_kind": rng.choice(["crash", "timeout", "oom", "assert"]),
            "top_frame": f"frame_0x{rng.randint(0, 0xFFFF):x}",
            "language": lang,
        }
        spec = generate_regression_test(crash, payload, language=lang)
        generated.append(spec)

        # Filename must be a bare basename.
        assert Path(spec.filename).name == spec.filename, spec.filename

        # Payload cap enforced.
        assert len(bytes.fromhex(spec.payload_hex)) <= 4096

        # No standalone ``import os`` line may appear.
        assert not any(
            line.strip() == "import os" for line in spec.test_code.splitlines()
        ), spec.test_code

        # Every generated Python test must parse cleanly.
        if spec.language == "python":
            ast.parse(spec.test_code)
            assert spec.filename.endswith(".py")
        elif spec.language == "rust":
            assert spec.filename.endswith(".rs")
        else:
            assert spec.filename.endswith(".c")

        # Writing into tmp_path stays inside it.
        out_dir = tmp_path / "gen_out"
        written = write_regression_test(spec, out_dir)
        assert written.resolve().is_relative_to(tmp_path.resolve())


def test_campaign_diff_analyzer_matrix_and_readonly_sqlite(tmp_path: Path) -> None:
    """Verify verdict matrix and read-only SQLite campaign comparison."""

    from fuzzer_llm.verification.campaign_diff_analyzer import (
        CampaignDiffReport,
        compare_campaign_dbs,
        compare_campaign_snapshots,
    )

    same = {
        "campaign_id": "same",
        "cov_edges": [10, 20],
        "execs_per_sec": [100.0, 110.0],
        "crash_signatures": ["a"],
    }
    rep = compare_campaign_snapshots(same, same)
    assert rep.verdict == "neutral"
    assert rep.cov_edge_delta == 0

    base = {
        "campaign_id": "base",
        "cov_edges": [100],
        "execs_per_sec": [100.0],
        "crash_signatures": ["a"],
    }
    improved = {
        "campaign_id": "improved",
        "cov_edges": [200],
        "execs_per_sec": [120.0],
        "crash_signatures": ["a", "b"],
    }
    rep = compare_campaign_snapshots(base, improved)
    assert rep.verdict == "improved"
    assert rep.cov_edge_delta > 0

    rep = compare_campaign_snapshots(improved, base)
    assert rep.verdict == "regressed"
    assert rep.cov_edge_delta < 0

    empty = {
        "campaign_id": "empty",
        "cov_edges": [],
        "execs_per_sec": [],
        "crash_signatures": [],
    }
    rep = compare_campaign_snapshots(empty, empty)
    assert rep.verdict == "insufficient_data"

    db = _seed_demo_db(tmp_path)
    conn = sqlite3.connect(str(db))
    try:
        cids = [
            row[0]
            for row in conn.execute(
                "SELECT id FROM campaigns ORDER BY started_at_ms ASC"
            ).fetchall()
        ]
    finally:
        conn.close()
    assert len(cids) >= 2

    report = compare_campaign_dbs(
        db, db, baseline_id=cids[0], candidate_id=cids[1]
    )
    assert isinstance(report, CampaignDiffReport)
    assert report.cov_edge_delta != 0
    json.dumps(report.to_dict())


def test_wave_t_cli_round_trips(tmp_path: Path) -> None:
    """Round-trip CLI commands via ``CliRunner``."""

    import typer

    from fuzzer_llm.cli.wave_t_cmd import register_wave_t_cmds

    app = typer.Typer()
    register_wave_t_cmds(app)
    runner = CliRunner()

    crash_json = tmp_path / "crash.json"
    crash_json.write_text(
        json.dumps({"id": "fuzz-cli-1", "target_id": "t1"}), encoding="utf-8"
    )
    payload_file = tmp_path / "payload.bin"
    payload_file.write_bytes(b"\x00\x01\x02\x03")
    out_dir = tmp_path / "rust_out"

    gen_res = runner.invoke(
        app,
        [
            "gen-regression-test",
            str(crash_json),
            str(payload_file),
            "--lang",
            "rust",
            "--out-dir",
            str(out_dir),
        ],
    )
    assert gen_res.exit_code == 0, gen_res.output
    data = json.loads(gen_res.output)
    written = data.get("written_path") or data["filename"]
    written_path = Path(written)
    if not written_path.is_absolute():
        written_path = out_dir / written_path
    assert written_path.is_file()

    db = _seed_demo_db(tmp_path)
    conn = sqlite3.connect(str(db))
    try:
        cids = [
            row[0]
            for row in conn.execute(
                "SELECT id FROM campaigns ORDER BY started_at_ms ASC"
            ).fetchall()
        ]
    finally:
        conn.close()
    assert len(cids) >= 2

    diff_res = runner.invoke(
        app,
        [
            "diff-campaigns",
            str(db),
            str(db),
            "--baseline-id",
            cids[0],
            "--candidate-id",
            cids[1],
        ],
    )
    assert diff_res.exit_code == 0, diff_res.output
    report = json.loads(diff_res.output)
    assert "cov_edge_delta" in report
    assert "verdict" in report


def test_seed_demo_coverage_snapshots_and_triage_bar_antislop(tmp_path: Path) -> None:
    """Verify seeded coverage snapshots and React triage anti-patterns."""

    db = _seed_demo_db(tmp_path)
    conn = sqlite3.connect(str(db))
    try:
        count = conn.execute(
            "SELECT count(*) FROM coverage_snapshots"
        ).fetchone()[0]
        assert count == 8

        rows = conn.execute(
            "SELECT coverage_json FROM coverage_snapshots"
        ).fetchall()
    finally:
        conn.close()

    for (raw_json,) in rows:
        payload = json.loads(raw_json)
        assert isinstance(payload, dict)
        assert "target_id" in payload
        assert payload["total_covered_lines"] > 0
        assert isinstance(payload["files"], list)
        assert len(payload["files"]) >= 1
        assert isinstance(payload["blockers"], list)
        assert len(payload["blockers"]) >= 1

    triage_bar = (
        REPO_ROOT
        / "arena"
        / "web"
        / "src"
        / "components"
        / "CrashTriageBar.tsx"
    ).read_text(encoding="utf-8")
    crashes_view = (
        REPO_ROOT
        / "arena"
        / "web"
        / "src"
        / "components"
        / "CrashesView.tsx"
    ).read_text(encoding="utf-8")

    assert not re.search(r"#[0-9A-Fa-f]{6}\b", triage_bar)
    assert "\u2014" not in triage_bar
    assert "\u2013" not in triage_bar
    assert "dangerouslySetInnerHTML" not in triage_bar
    assert "onSelectSeverity={" in crashes_view