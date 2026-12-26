"""M699: Wave AA Self-Fuzz v18 + Integration Tests."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_aa_cmd import register_wave_aa_cmds
from fuzzer_llm.target_ingestion.instrumentation_recipes import (
    generate_repo_build_recipes,
    get_recipe_for_language,
)
from fuzzer_llm.verification.crash_cluster_export import export_db_crash_clusters

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_instrumentation_recipes_all_ecosystems_and_unshare_net(tmp_path: Path) -> None:
    recipes = [
        get_recipe_for_language("c", engine="libfuzzer"),
        get_recipe_for_language("c", engine="aflpp"),
        get_recipe_for_language("rust"),
        get_recipe_for_language("python"),
        get_recipe_for_language("go"),
        get_recipe_for_language("cobol"),
    ]

    for recipe in recipes:
        assert recipe is not None
        assert "--unshare-net" in recipe.bwrap_build_cmd
        assert recipe.compiler_flags or recipe.bwrap_build_cmd

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "go.mod").write_text("module demo\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )

    generated = generate_repo_build_recipes(tmp_path)
    assert len(generated) >= 2
    dedup_keys = {r.to_dict().get("language") or r.to_dict().get("ecosystem") for r in generated}
    assert len(dedup_keys) == len(generated)


def test_crash_cluster_export_readonly_demo_db(tmp_path: Path) -> None:
    seed_script = REPO_ROOT / "scripts" / "seed_demo_arena_db.py"
    subprocess.run(
        [sys.executable, str(seed_script), str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    report = export_db_crash_clusters(tmp_path / "arena_demo.db")

    assert report.raw_crash_rows >= 4
    assert report.unique_clusters >= 1
    assert 0.0 <= report.dedup_reduction_pct <= 100.0
    assert "|" in report.markdown
    assert "\u2014" not in report.markdown
    assert "\u2013" not in report.markdown


def test_wave_aa_cli_round_trips(tmp_path: Path) -> None:
    app = typer.Typer()
    register_wave_aa_cmds(app)
    runner = CliRunner()

    result = runner.invoke(app, ["gen-build-recipes", str(REPO_ROOT)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["recipes"]

    seed_script = REPO_ROOT / "scripts" / "seed_demo_arena_db.py"
    subprocess.run(
        [sys.executable, str(seed_script), str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    result2 = runner.invoke(app, ["cluster-db-crashes", str(tmp_path / "arena_demo.db")])
    assert result2.exit_code == 0, result2.output
    payload2 = json.loads(result2.output)
    assert payload2["unique_clusters"] >= 1


def test_wave_aa_campaign_roi_card_antislop_and_mount() -> None:
    card_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "CampaignRoiCard.tsx"
    view_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "CompareView.tsx"

    card_src = card_path.read_text(encoding="utf-8")
    view_src = view_path.read_text(encoding="utf-8")

    hex_literals = re.findall(r"#[0-9A-Fa-f]{3,8}\b", card_src)
    assert hex_literals == [], f"hex literals found: {hex_literals}"
    assert "\u2014" not in card_src
    assert "\u2013" not in card_src
    assert "dangerouslySetInnerHTML" not in card_src
    assert "CampaignRoiCard" in view_src
    assert re.search(r"import\s+[^;]*CampaignRoiCard[^;]*;", view_src) is not None
    assert re.search(r"<CampaignRoiCard\b", view_src) is not None