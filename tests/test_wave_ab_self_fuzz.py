"""M707: Wave AB Self-Fuzz v19 + Integration Tests."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_ab_cmd import register_wave_ab_cmds
from fuzzer_llm.verification.executive_audit_bundle import (
    generate_executive_audit_bundle,
    write_executive_audit_bundle,
)
from fuzzer_llm.verification.live_bench_verifier import verify_bench_readiness

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = REPO_ROOT / "eval_benchmark"
SEED_SCRIPT = REPO_ROOT / "scripts" / "seed_demo_arena_db.py"
WEB_COMPONENTS = REPO_ROOT / "arena" / "web" / "src" / "components"

HEX_LITERAL_RE = re.compile(r"#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")
EM_DASH = "\u2014"
EN_DASH = "\u2013"


def _seed_demo_db(tmp_path: Path) -> Path:
    subprocess.run(
        [sys.executable, str(SEED_SCRIPT), str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return tmp_path / "arena_demo.db"


def test_live_bench_verifier_dry_run_and_danger_gate() -> None:
    report = verify_bench_readiness(BENCH_DIR)
    assert report.mode == "dry_run"
    assert report.zero_network_enforced is True
    assert report.toolchains.python3 is True

    with pytest.raises(PermissionError):
        verify_bench_readiness(BENCH_DIR, execute_live=True)


def test_executive_audit_bundle_readonly_demo_db(tmp_path: Path) -> None:
    db_path = _seed_demo_db(tmp_path)
    bundle = generate_executive_audit_bundle(db_path)
    out_dir = tmp_path / "audit"
    write_executive_audit_bundle(bundle, out_dir)

    assert bundle.peak_edges > 0
    assert bundle.unique_crash_clusters >= 1
    assert (out_dir / "executive_audit.json").is_file()
    assert (out_dir / "executive_audit.md").is_file()
    assert EM_DASH not in bundle.markdown
    assert EN_DASH not in bundle.markdown


def test_wave_ab_cli_round_trips(tmp_path: Path) -> None:
    app = typer.Typer()
    register_wave_ab_cmds(app)
    runner = CliRunner()

    readiness_result = runner.invoke(
        app, ["verify-bench-readiness", str(BENCH_DIR)]
    )
    assert readiness_result.exit_code == 0, readiness_result.output
    readiness_payload = json.loads(readiness_result.output)
    assert readiness_payload["mode"] == "dry_run"

    db_path = _seed_demo_db(tmp_path)
    out_dir = tmp_path / "cli_audit"
    bundle_result = runner.invoke(
        app,
        ["export-audit-bundle", str(db_path), "--out-dir", str(out_dir)],
    )
    assert bundle_result.exit_code == 0, bundle_result.output
    bundle_payload = json.loads(bundle_result.output)
    written_md = Path(bundle_payload["written_md"])
    assert written_md.is_file()


def test_wave_ab_profile_card_antislop_and_mount() -> None:
    card_path = WEB_COMPONENTS / "ThroughputProfileCard.tsx"
    view_path = WEB_COMPONENTS / "SeedSynthesisView.tsx"

    card_src = card_path.read_text(encoding="utf-8")
    view_src = view_path.read_text(encoding="utf-8")

    assert HEX_LITERAL_RE.search(card_src) is None
    assert EM_DASH not in card_src
    assert EN_DASH not in card_src
    assert "dangerouslySetInnerHTML" not in card_src

    assert "ThroughputProfileCard" in view_src
    assert re.search(
        r"import\s+\{[^}]*\bThroughputProfileCard\b[^}]*\}\s+from",
        view_src,
    ) is not None
    assert re.search(r"<\s*ThroughputProfileCard\b", view_src) is not None