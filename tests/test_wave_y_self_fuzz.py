"""M683: Wave Y Self-Fuzz v16 + Integration Tests."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_y_cmd import register_wave_y_cmds
from fuzzer_llm.target_ingestion.input_type_inferrer import (
    infer_input_adapters_from_source,
)
from fuzzer_llm.verification.ci_gate_report import (
    CiPolicyThresholds,
    evaluate_campaign_db_gate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestInputTypeInferrerMultilangAndRedos:
    """Test multi-language input type inference and ReDoS immunity."""

    def test_input_type_inferrer_multilang_and_redos(self):
        # Python sources: bytes, str, dict, Path, multi-arg
        py_src = (
            "def process(data: bytes, name: str):\n"
            "    pass\n"
            "def lookup(config: dict):\n"
            "    pass\n"
            "def read_file(path: Path):\n"
            "    pass\n"
        )
        report = infer_input_adapters_from_source(
            py_src, language="python", file_path="test.py"
        )
        assert report.language == "python"
        assert report.functions_analyzed >= 3
        recs = report.recommendations
        assert len(recs) >= 3

        # Verify adapter kinds are assigned
        adapter_kinds = {r.adapter_kind for r in recs}
        assert len(adapter_kinds) >= 1

        # Rust sources: &[u8], serde_json::Value, multi-arg
        rust_src = (
            "fn parse(data: &[u8]) -> bool {\n"
            "    true\n"
            "}\n"
            "fn handle(json_val: serde_json::Value) {\n"
            "}\n"
            "fn multi(a: u32, b: String) {\n"
            "}\n"
        )
        rust_report = infer_input_adapters_from_source(
            rust_src, language="rust", file_path="test.rs"
        )
        assert rust_report.language == "rust"
        assert rust_report.functions_analyzed >= 3

        # C source: const uint8_t *data, size_t len
        c_src = (
            "void process(const uint8_t *data, size_t len) {\n"
            "}\n"
        )
        c_report = infer_input_adapters_from_source(
            c_src, language="c_cpp", file_path="test.c"
        )
        assert c_report.language == "c_cpp"
        assert c_report.functions_analyzed >= 1

        # Go source: []byte
        go_src = (
            "func handler(data []byte) error {\n"
            "    return nil\n"
            "}\n"
        )
        go_report = infer_input_adapters_from_source(
            go_src, language="go", file_path="test.go"
        )
        assert go_report.language == "go"
        assert go_report.functions_analyzed >= 1

        # TypeScript source: Record<string, unknown>
        ts_src = (
            "function handle(obj: Record<string, unknown>): void {\n"
            "}\n"
        )
        ts_report = infer_input_adapters_from_source(
            ts_src, language="typescript", file_path="test.ts"
        )
        assert ts_report.language == "typescript"
        assert ts_report.functions_analyzed >= 1

        # ReDoS immunity: 100 KiB adversarial signature
        adversarial = "def f(" + "a: int, " * 12000 + "):\n    pass\n"
        start = time.perf_counter()
        redos_report = infer_input_adapters_from_source(
            adversarial, language="python", file_path="big.py"
        )
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"ReDoS suspected: took {elapsed:.3f}s"
        assert redos_report.functions_analyzed >= 1


class TestCiGateReportReadonlySqliteMatrix:
    """Test CI gate report with read-only SQLite matrix."""

    def test_ci_gate_report_readonly_sqlite_matrix(self, tmp_path):
        # Seed demo DB
        seed_script = REPO_ROOT / "scripts" / "seed_demo_arena_db.py"
        result = subprocess.run(
            [sys.executable, str(seed_script), str(tmp_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0

        # Find the seeded database
        db_files = list(tmp_path.glob("*.db")) + list(tmp_path.glob("*.sqlite"))
        assert len(db_files) >= 1, f"No DB file found in {tmp_path}"
        db_path = db_files[0]

        # Evaluate strict default thresholds (max_critical_crashes=0)
        strict_eval = evaluate_campaign_db_gate(
            db_path,
            thresholds=CiPolicyThresholds(max_critical_crashes=0),
        )
        assert strict_eval.verdict == "fail"
        assert strict_eval.exit_code == 1
        assert strict_eval.critical_crashes >= 1
        assert strict_eval.line_coverage_pct > 50.0

        # Evaluate relaxed thresholds
        relaxed_eval = evaluate_campaign_db_gate(
            db_path,
            thresholds=CiPolicyThresholds(
                max_critical_crashes=5,
                max_high_crashes=5,
                min_line_coverage_pct=50.0,
            ),
        )
        assert relaxed_eval.verdict == "pass"
        assert relaxed_eval.exit_code == 0

        # Clean Markdown table with "|" and zero em/en dashes
        markdown = relaxed_eval.markdown
        assert "|" in markdown
        assert "\u2014" not in markdown  # em dash
        assert "\u2013" not in markdown  # en dash


class TestWaveYCliRoundTrips:
    """Test Wave Y CLI command round trips."""

    def test_wave_y_cli_round_trips(self, tmp_path):
        app = typer.Typer()
        register_wave_y_cmds(app)
        runner = CliRunner()

        # Create temp Rust file for infer-input-adapters
        rs_file = tmp_path / "sample.rs"
        rs_file.write_text(
            "fn parse(data: &[u8]) -> bool {\n"
            "    true\n"
            "}\n",
            encoding="utf-8",
        )

        # Invoke infer-input-adapters
        result = runner.invoke(app, ["infer-input-adapters", str(rs_file)])
        assert result.exit_code == 0
        output = json.loads(result.output)
        assert "recommendations" in output
        assert isinstance(output["recommendations"], list)
        assert len(output["recommendations"]) >= 1

        # Seed demo DB for eval-ci-gate
        seed_script = REPO_ROOT / "scripts" / "seed_demo_arena_db.py"
        subprocess.run(
            [sys.executable, str(seed_script), str(tmp_path)],
            check=True,
            capture_output=True,
            text=True,
        )

        # Find the seeded database
        db_files = list(tmp_path.glob("*.db")) + list(tmp_path.glob("*.sqlite"))
        assert len(db_files) >= 1
        db_path = db_files[0]

        # Invoke eval-ci-gate with relaxed thresholds
        result = runner.invoke(
            app,
            [
                "eval-ci-gate",
                str(db_path),
                "--max-critical",
                "5",
                "--max-high",
                "5",
            ],
        )
        assert result.exit_code == 0
        output = json.loads(result.output)
        assert "verdict" in output
        assert output["verdict"] == "pass"


class TestWaveYCiGateBadgeAntislopAndCompareHydration:
    """Test CI gate badge antislop and compare hydration."""

    def test_wave_y_ci_gate_badge_antislop_and_compare_hydration(self):
        # Read CiGateBadge.tsx
        badge_path = (
            REPO_ROOT / "arena" / "web" / "src" / "components" / "CiGateBadge.tsx"
        )
        assert badge_path.is_file(), f"Missing {badge_path}"
        badge_content = badge_path.read_text(encoding="utf-8")

        # Assert ZERO #RRGGBB/#RGB hex literals
        import re

        hex_pattern = re.compile(r"#[0-9a-fA-F]{3,6}\b")
        hex_matches = hex_pattern.findall(badge_content)
        assert len(hex_matches) == 0, f"Found hex literals: {hex_matches}"

        # Assert ZERO em/en dashes
        assert "\u2014" not in badge_content, "Found em dash in CiGateBadge.tsx"
        assert "\u2013" not in badge_content, "Found en dash in CiGateBadge.tsx"

        # Assert ZERO dangerouslySetInnerHTML
        assert (
            "dangerouslySetInnerHTML" not in badge_content
        ), "Found dangerouslySetInnerHTML in CiGateBadge.tsx"

        # Read CompareView.tsx
        compare_path = (
            REPO_ROOT / "arena" / "web" / "src" / "components" / "CompareView.tsx"
        )
        assert compare_path.is_file(), f"Missing {compare_path}"
        compare_content = compare_path.read_text(encoding="utf-8")

        # Assert CiGateBadge is imported/mounted
        assert (
            "CiGateBadge" in compare_content
        ), "CiGateBadge not found in CompareView.tsx"

        # Assert Array.isArray(raw.targets) unwraps coverage
        assert (
            "Array.isArray" in compare_content
        ), "Array.isArray not found in CompareView.tsx"