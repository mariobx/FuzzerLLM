"""M667: Wave W Self-Fuzz v14 + Integration Tests."""

from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_w_cmd import register_wave_w_cmds
from fuzzer_llm.target_ingestion.blast_radius import score_sources_blast_radius
from fuzzer_llm.verification.fuzzbench_export import (
    export_fuzzbench_csv,
    export_fuzzbench_json,
    load_fuzzbench_bundle,
    render_fuzzbench_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestFuzzbenchExportReadonlyDemoDb:
    """Test 1: FuzzBench export against a seeded demo SQLite DB."""

    def test_fuzzbench_export_readonly_demo_db(self, tmp_path: Path) -> None:
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "seed_demo_arena_db.py"), str(db_dir)],
            check=True,
            capture_output=True,
            text=True,
        )

        # Locate the seeded SQLite database
        db_files = list(db_dir.glob("*.db")) + list(db_dir.glob("*.sqlite*"))
        assert len(db_files) > 0, "No database file found after seeding"
        db_path = db_files[0]

        bundle = load_fuzzbench_bundle(db_path)

        # CSV export and verification
        csv_path = tmp_path / "fuzzbench.csv"
        export_fuzzbench_csv(bundle, csv_path)
        assert csv_path.is_file(), "CSV file was not created"

        with open(csv_path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)
        assert len(rows) >= 30, f"Expected >= 30 CSV rows, got {len(rows)}"
        edges_covered_values = [int(r["edges_covered"]) for r in rows if "edges_covered" in r]
        assert all(v > 0 for v in edges_covered_values), "All edges_covered values should be positive"

        # JSON export and verification
        json_path = tmp_path / "fuzzbench.json"
        export_fuzzbench_json(bundle, json_path)
        assert json_path.is_file(), "JSON file was not created"

        with open(json_path, encoding="utf-8") as fh:
            json_data = json.load(fh)
        assert isinstance(json_data, dict), "JSON payload should be a dict"
        assert json_data.get("peak_edges", 0) > 0, "peak_edges should be positive in JSON export"

        # Markdown export and verification
        md_text = render_fuzzbench_markdown(bundle)
        assert "|" in md_text, "Markdown should contain table pipe characters"
        table_rows = [line for line in md_text.splitlines() if line.strip().startswith("|")]
        assert len(table_rows) >= 2, "Markdown should have at least a header and separator row"
        assert "\u2014" not in md_text, "Markdown must not contain em dashes"
        assert "\u2013" not in md_text, "Markdown must not contain en dashes"


class TestBlastRadiusCrossLangAndRedosImmunity:
    """Test 2: Blast radius scoring across languages + ReDoS immunity."""

    def test_blast_radius_cross_lang_and_redos_immunity(self) -> None:
        # Build a 3-file mini-repo with cross-language sources
        server_rs = (
            "use axum::Router;\n"
            "use serde_json::Value;\n"
            "mod parser;\n"
            "fn main() {\n"
            "    let _r: Router = Router::new();\n"
            "}\n"
        )
        parser_rs = (
            "pub unsafe fn parse(input: &[u8]) -> Vec<u8> {\n"
            "    input.to_vec()\n"
            "}\n"
        )
        util_py = (
            "import json\n"
            "\n"
            "def load(path):\n"
            "    with open(path) as f:\n"
            "        return json.loads(f.read())\n"
        )

        sources = {
            "server.rs": server_rs,
            "parser.rs": parser_rs,
            "util.py": util_py,
        }

        report = score_sources_blast_radius(sources)
        result = report if isinstance(report, dict) else report.to_dict()

        assert result["files_scanned"] == 3, f"Expected 3 files scanned, got {result['files_scanned']}"
        assert result["boundary_modules"] >= 2, (
            f"Expected >= 2 boundary modules, got {result['boundary_modules']}"
        )
        assert result["dependency_edges"] >= 1, (
            f"Expected >= 1 dependency edge, got {result['dependency_edges']}"
        )

        ranked = result.get("ranked_modules", [])
        scores = [m["blast_score"] for m in ranked] if ranked else []
        assert scores == sorted(scores, reverse=True), "Scores should be sorted descending"
        for s in scores:
            assert 0.0 <= s <= 100.0, f"Score {s} out of range [0.0, 100.0]"

        # ReDoS immunity test: adversarial input must not cause timeout
        adversarial_input = "import " + "a." * 25000 + "\n" + "open(" * 5000
        redos_sources = {"adversarial.py": adversarial_input}

        start = time.monotonic()
        score_sources_blast_radius(redos_sources)
        elapsed = time.monotonic() - start

        assert elapsed < 1.0, f"ReDoS immunity violated: took {elapsed:.3f}s (limit 1.0s)"


class TestWaveWCliRoundTrips:
    """Test 3: CLI round-trip invocations for Wave W commands."""

    def test_wave_w_cli_round_trips(self, tmp_path: Path) -> None:
        app = typer.Typer()
        register_wave_w_cmds(app)
        runner = CliRunner()

        # Seed a demo DB first
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "seed_demo_arena_db.py"), str(db_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        db_files = list(db_dir.glob("*.db")) + list(db_dir.glob("*.sqlite*"))
        assert len(db_files) > 0, "No database file found after seeding"
        db_path = db_files[0]

        # Invoke export-fuzzbench with --out-csv and --markdown
        csv_out = tmp_path / "cli_output.csv"
        result = runner.invoke(
            app,
            ["export-fuzzbench", str(db_path), "--out-csv", str(csv_out), "--markdown"],
        )
        assert result.exit_code == 0, f"export-fuzzbench failed: {result.output}"

        cli_json = json.loads(result.output)
        assert isinstance(cli_json, dict), "CLI output should be valid JSON"
        assert cli_json.get("peak_edges", 0) > 0, "peak_edges should be positive from CLI output"
        assert csv_out.is_file(), "CSV file specified via --out-csv should exist"

        # Invoke score-blast-radius on a small repo directory
        repo_dir = tmp_path / "mini_repo"
        repo_dir.mkdir()
        (repo_dir / "main.rs").write_text(
            "use std::io;\nmod util;\nfn main() { println!(\"hi\"); }\n",
            encoding="utf-8",
        )
        (repo_dir / "util.py").write_text(
            "import json\n\ndef parse(data):\n    return json.loads(data)\n",
            encoding="utf-8",
        )

        result2 = runner.invoke(app, ["score-blast-radius", str(repo_dir)])
        assert result2.exit_code == 0, f"score-blast-radius failed: {result2.output}"

        blast_json = json.loads(result2.output)
        assert isinstance(blast_json, dict), "CLI blast radius output should be valid JSON"
        assert "ranked_modules" in blast_json, "Output should contain ranked_modules key"


class TestWaveWCoreAllocCardAntislopAndMount:
    """Test 4: CoreAllocationCard antislop checks and NodesView mount verification."""

    def test_wave_w_core_alloc_card_antislop_and_mount(self) -> None:
        core_card_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "CoreAllocationCard.tsx"
        nodes_view_path = REPO_ROOT / "arena" / "web" / "src" / "components" / "NodesView.tsx"

        assert core_card_path.is_file(), f"Missing file: {core_card_path}"
        assert nodes_view_path.is_file(), f"Missing file: {nodes_view_path}"

        core_card_content = core_card_path.read_text(encoding="utf-8")
        nodes_view_content = nodes_view_path.read_text(encoding="utf-8")

        # Zero hex color literals (#RRGGBB or #RGB)
        hex_color_pattern = re.compile(r"#(?:[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?)\b")
        hex_matches = hex_color_pattern.findall(core_card_content)
        assert len(hex_matches) == 0, (
            f"Found {len(hex_matches)} hex color literals in CoreAllocationCard.tsx: {hex_matches}"
        )

        # Zero em/en dashes
        assert "\u2014" not in core_card_content, "CoreAllocationCard.tsx must not contain em dashes"
        assert "\u2013" not in core_card_content, "CoreAllocationCard.tsx must not contain en dashes"

        # Zero dangerouslySetInnerHTML
        assert "dangerouslySetInnerHTML" not in core_card_content, (
            "CoreAllocationCard.tsx must not use dangerouslySetInnerHTML"
        )

        # CoreAllocationCard is imported and mounted in NodesView.tsx
        assert "CoreAllocationCard" in nodes_view_content, (
            "NodesView.tsx must import/reference CoreAllocationCard"
        )
        # Verify it appears as a JSX element (mounted), not just in an import statement
        jsx_usage = re.search(r"<CoreAllocationCard[\s/>]", nodes_view_content)
        assert jsx_usage is not None, (
            "NodesView.tsx must mount CoreAllocationCard as a JSX component"
        )