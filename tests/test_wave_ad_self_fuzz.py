"""Self-fuzzing & E2E verification tests for Wave AD M718/M719/M722."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import struct
import tempfile
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.benchmarks.release_gate import (
    evaluate_release_gate,
    load_campaign_metrics,
    render_release_gate_markdown,
)
from fuzzer_llm.cli.wave_ad_cmd import register_wave_ad_cmds
from fuzzer_llm.verification.format_profiler import (
    format_profile_to_afl_dict,
    profile_corpus_format,
)


def test_format_profiler_magic_framing_and_dict() -> None:
    """Verify profiler detects magic/framing/tokens, excludes symlinks, handles missing dir."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir) / "corpus"
        root.mkdir()
        # Binary file: \x89PNG magic + u16 BE length prefix (length == data_len - 2)
        # Correct: PNG magic first, then a second file with u16 BE framing
        png_data = b"\x89PNG" + b"\x00" * 20
        (root / "img.png").write_bytes(png_data)

        framed_payload = b"HELLO WORLD!"  # 12 bytes
        framed_file = struct.pack(">H", len(framed_payload)) + framed_payload
        (root / "framed.bin").write_bytes(framed_file)

        (root / "req.txt").write_text("GET /api HTTP/1.1\n")
        link = root / "escape.lnk"
        with contextlib.suppress(OSError):
            link.symlink_to("/etc/passwd")

        profile = profile_corpus_format(root)
        # Symlink excluded: only 3 real files scanned
        assert profile["files_scanned"] == 3
        hex_prefixes = [m["hex"] for m in profile["magic_prefixes"]]
        assert "89504e47" in hex_prefixes
        assert "u16_be" in profile["length_prefix_hints"]
        token_names = {t["token"] for t in profile["tokens"]}
        assert "GET" in token_names or "/api" in token_names

        afl_out = format_profile_to_afl_dict(profile)
        if afl_out:
            for line in afl_out.strip().splitlines():
                assert '"' in line and "=" in line

    # Missing directory must never raise
    missing = profile_corpus_format(Path("/nonexistent_dir_xyz"))
    assert missing["files_scanned"] == 0


def test_release_gate_determinism_and_adversarial() -> None:
    """Verify PASS/FAIL/WARN verdicts, deterministic signature, no dashes, NaN safety."""
    base = {
        "label": "b", "cov_edges": 1000, "execs_per_sec": 500.0,
        "unique_crashes": 2, "critical_crashes": 0, "stability_pct": 95.0,
    }
    cand_pass = {
        "label": "c", "cov_edges": 1010, "execs_per_sec": 490.0,
        "unique_crashes": 2, "critical_crashes": 0, "stability_pct": 96.0,
    }
    r1 = evaluate_release_gate(base, cand_pass)
    assert r1["verdict"] == "PASS"

    cand_drop = {**cand_pass, "cov_edges": 500}
    assert evaluate_release_gate(base, cand_drop)["verdict"] == "FAIL"

    cand_crit = {**cand_pass, "critical_crashes": 3}
    assert evaluate_release_gate(base, cand_crit)["verdict"] == "FAIL"

    cand_slow = {**cand_pass, "execs_per_sec": 100.0}
    assert evaluate_release_gate(base, cand_slow)["verdict"] == "WARN"

    sig_a = evaluate_release_gate(base, cand_pass)["signature_sha256"]
    sig_b = evaluate_release_gate(base, cand_pass)["signature_sha256"]
    assert sig_a == sig_b and len(sig_a) == 64

    md = render_release_gate_markdown(r1)
    assert "\u2013" not in md and "\u2014" not in md

    for bad_val in (float("nan"), float("inf"), -1.0):
        report = evaluate_release_gate(
            base, cand_pass, max_cov_drop_pct=bad_val, max_tps_drop_pct=bad_val,
        )
        assert isinstance(report["verdict"], str)


def test_release_gate_sqlite_readonly_mode() -> None:
    """Verify read-only SQLite load returns expected metrics; missing DB is safe."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "campaign.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "CREATE TABLE telemetry_snapshots (id INTEGER PRIMARY KEY, aggregate_json TEXT)"
        )
        conn.execute("CREATE TABLE crashes (id INTEGER PRIMARY KEY, signature TEXT, severity TEXT)")
        agg = json.dumps({"cov_edges": 4200, "execs_per_sec": 310.5, "total_execs": 0})
        conn.execute("INSERT INTO telemetry_snapshots (aggregate_json) VALUES (?)", (agg,))
        conn.execute("INSERT INTO crashes (signature, severity) VALUES (?, ?)", ("sig_a", "critical"))
        conn.execute("INSERT INTO crashes (signature, severity) VALUES (?, ?)", ("sig_b", "high"))
        conn.commit()
        conn.close()

        metrics = load_campaign_metrics(db_path)
        assert metrics["cov_edges"] == 4200
        assert abs(metrics["execs_per_sec"] - 310.5) < 0.01
        assert metrics["unique_crashes"] == 2
        assert metrics["critical_crashes"] == 1

    missing_db = Path(tempfile.gettempdir()) / "no_such_campaign_file.db"
    assert not missing_db.exists()
    result = load_campaign_metrics(missing_db)
    assert isinstance(result, dict) and "cov_edges" in result


def test_wave_ad_cli_commands() -> None:
    """Verify Typer CLI commands for format-profile and release-gate exit 0."""
    runner = CliRunner()
    app = typer.Typer()
    register_wave_ad_cmds(app)

    with tempfile.TemporaryDirectory() as tmpdir:
        corpus = Path(tmpdir) / "corpus"
        corpus.mkdir()
        (corpus / "seed.bin").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

        r = runner.invoke(app, ["format-profile", str(corpus)])
        assert r.exit_code == 0
        parsed = json.loads(r.output)
        assert "files_scanned" in parsed

        r = runner.invoke(app, ["format-profile", str(corpus), "--afl-dict"])
        assert r.exit_code == 0

        base_json = Path(tmpdir) / "base.json"
        cand_json = Path(tmpdir) / "cand.json"
        base_json.write_text(json.dumps({
            "label": "b", "cov_edges": 100, "execs_per_sec": 50.0,
            "unique_crashes": 0, "critical_crashes": 0, "stability_pct": 90.0,
        }))
        cand_json.write_text(json.dumps({
            "label": "c", "cov_edges": 105, "execs_per_sec": 48.0,
            "unique_crashes": 0, "critical_crashes": 0, "stability_pct": 91.0,
        }))

        r = runner.invoke(app, ["release-gate", str(base_json), str(cand_json)])
        assert r.exit_code == 0
        parsed_rg = json.loads(r.output)
        assert "verdict" in parsed_rg

        r = runner.invoke(
            app, ["release-gate", str(base_json), str(cand_json), "--markdown"]
        )
        assert r.exit_code == 0
        assert "# Release Gate Report" in r.output