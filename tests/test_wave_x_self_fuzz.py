"""M675: Wave X Self-Fuzz v15 + Full Offline E2E Pipeline Integration Tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_x_cmd import register_wave_x_cmds
from fuzzer_llm.target_ingestion.target_rank_fusion import (
    fuse_ranked_lists,
    fuse_repo_target_ranks,
)
from fuzzer_llm.verification.e2e_pipeline_verifier import verify_offline_e2e_pipeline

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_DIR = REPO_ROOT / "src" / "fuzzer_llm" / "target_ingestion"


def test_rrf_target_rank_fusion_properties() -> None:
    """RRF fusion ranks consensus leader first and handles empty input."""
    fused = fuse_ranked_lists({"s1": ["a", "b"], "s2": ["b", "a"], "s3": ["b", "c"]})
    assert fused, "Expected non-empty fused ranking"
    assert fused[0][0] == "b", f"Expected 'b' ranked first, got {fused[0][0]!r}"

    assert fuse_ranked_lists({}) == []

    report = fuse_repo_target_ranks(TARGET_DIR, max_files=25, top_k=10)
    assert report.files_scanned >= 5, f"Expected >= 5 files scanned, got {report.files_scanned}"
    assert len(report.ranked_targets) >= 3, (
        f"Expected >= 3 ranked targets, got {len(report.ranked_targets)}"
    )

    scores = [t.rrf_score for t in report.ranked_targets]
    for idx in range(len(scores) - 1):
        assert scores[idx] >= scores[idx + 1], (
            f"Scores not monotonic descending at {idx}: {scores[idx]} < {scores[idx + 1]}"
        )

    for idx, target in enumerate(report.ranked_targets):
        assert target.rank == idx + 1, f"Expected rank {idx + 1}, got {target.rank}"


def test_offline_e2e_pipeline_verifier_all_6_stages(tmp_path: Path) -> None:
    """Full offline E2E pipeline runs all six stages end to end."""
    work_dir = tmp_path / "work"
    report = verify_offline_e2e_pipeline(
        TARGET_DIR, work_dir, protocol="tlv", max_files=25,
    )

    assert report.stages_total == 6, f"Expected 6 total stages, got {report.stages_total}"
    assert report.all_passed is True, (
        "Expected all_passed=True. Stages: "
        f"{[(s.stage, s.ok, s.summary) for s in report.stages]}"
    )
    assert report.stages_passed == 6, (
        f"Expected 6 stages passed, got {report.stages_passed}"
    )

    manifest = work_dir / "seeds" / "manifest.json"
    assert manifest.is_file(), f"Manifest missing at {manifest}"

    regressions_dir = work_dir / "regressions"
    assert regressions_dir.is_dir(), f"Regressions dir missing at {regressions_dir}"
    assert any(regressions_dir.iterdir()), (
        f"Expected at least one regression artifact in {regressions_dir}"
    )


def test_wave_x_cli_round_trips(tmp_path: Path) -> None:
    """Wave X CLI commands emit valid JSON and exit cleanly."""
    app = typer.Typer()
    register_wave_x_cmds(app)
    runner = CliRunner()

    fused_res = runner.invoke(
        app,
        ["fuse-target-ranks", str(TARGET_DIR), "--top-k", "5", "--max-files", "20"],
    )
    assert fused_res.exit_code == 0, f"fuse-target-ranks failed: {fused_res.output}"
    fused_data = json.loads(fused_res.output)
    assert isinstance(fused_data.get("ranked_targets"), list), (
        "Expected 'ranked_targets' list in CLI JSON"
    )

    work_dir = tmp_path / "cli_work"
    e2e_res = runner.invoke(
        app,
        ["verify-e2e-pipeline", str(TARGET_DIR), str(work_dir)],
    )
    assert e2e_res.exit_code == 0, f"verify-e2e-pipeline failed: {e2e_res.output}"
    e2e_data = json.loads(e2e_res.output)
    assert e2e_data.get("all_passed") is True, (
        f"Expected all_passed=True, got {e2e_data.get('all_passed')}"
    )


def test_wave_x_stopping_rule_card_antislop_and_mount() -> None:
    """StoppingRuleCard is anti-slop clean and mounted inside CompareView."""
    card_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "StoppingRuleCard.tsx"
    view_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "CompareView.tsx"

    assert card_path.is_file(), f"StoppingRuleCard.tsx missing at {card_path}"
    assert view_path.is_file(), f"CompareView.tsx missing at {view_path}"

    card = card_path.read_text(encoding="utf-8")

    hex_literals = re.findall(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b", card)
    assert not hex_literals, f"Hex color literals found: {hex_literals[:5]}"
    assert "\u2014" not in card, "Em dash found in StoppingRuleCard.tsx"
    assert "\u2013" not in card, "En dash found in StoppingRuleCard.tsx"
    assert "dangerouslySetInnerHTML" not in card, (
        "dangerouslySetInnerHTML found in StoppingRuleCard.tsx"
    )

    view = view_path.read_text(encoding="utf-8")
    assert re.search(r"import\s+[^;]*\bStoppingRuleCard\b[^;]*from", view), (
        "StoppingRuleCard is not imported in CompareView.tsx"
    )
    assert re.search(r"<StoppingRuleCard[\s/>]", view), (
        "StoppingRuleCard is imported but not mounted in CompareView.tsx"
    )