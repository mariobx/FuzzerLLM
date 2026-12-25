import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_aflpp_plan_cli_json_and_script(tmp_path: Path) -> None:
    """Tests aflpp-plan command with JSON output and script file generation."""
    script_path = tmp_path / "plan.sh"
    result = runner.invoke(
        app,
        [
            "aflpp-plan",
            "json_parser",
            "--cores",
            "6",
            "--script-out",
            str(script_path),
            "--json",
        ],
    )

    assert result.exit_code == 0
    assert script_path.is_file()
    text = script_path.read_text()
    assert "afl-fuzz" in text
    assert "AFL_TARGET" in text

    data = json.loads(result.stdout)
    assert data["target_name"] == "json_parser"
    assert data["total_cores"] == 6
    assert len(data["workers"]) == 6


def test_aflpp_plan_cli_markdown() -> None:
    """Tests aflpp-plan command with default Markdown output."""
    result = runner.invoke(
        app,
        ["aflpp-plan", "demo_target", "--cores", "4"],
    )

    assert result.exit_code == 0
    assert "demo_target" in result.stdout
    assert "main" in result.stdout


def test_ablation_bench_cli_refuses_without_danger_flag() -> None:
    """Tests that ablation-bench refuses to run without the danger flag."""
    result = runner.invoke(
        app,
        ["ablation-bench", "--max-runs", "100"],
    )

    assert result.exit_code == 2
    assert "--dangerously-execute-created-code" in result.stdout + result.stderr
