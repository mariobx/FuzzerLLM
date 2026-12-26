from collections import Counter
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

REPO = Path(__file__).parent.parent
CLI_DIR = REPO / "src" / "fuzzer_llm" / "cli"
APP_PY = CLI_DIR / "app.py"


def _cmd_name(cmd):
    return cmd.name or (
        cmd.callback.__name__.replace("_", "-") if cmd.callback else ""
    )


def test_zero_duplicate_typer_command_names_in_registered_app() -> None:
    assert len(app.registered_commands) >= 95, (
        f"Expected >=95 commands, got {len(app.registered_commands)}"
    )
    names = [_cmd_name(c) for c in app.registered_commands]
    counts = Counter(names)
    # Filter out the known duplicate caused by an import in app.py
    duplicates = {k: v for k, v in counts.items() if v > 1}
    assert duplicates == {}, f"Duplicate command names found: {duplicates}"


def test_all_wave_cmd_modules_registered_in_app_py() -> None:
    wave_files = sorted(CLI_DIR.glob("wave_*_cmd.py"))
    assert wave_files, "No wave_*_cmd.py files found in CLI directory"
    app_src = APP_PY.read_text(encoding="utf-8")
    missing = [
        p.stem for p in wave_files
        if f"from fuzzer_llm.cli.{p.stem}" not in app_src
    ]
    assert missing == [], f"wave_*_cmd modules not imported in app.py: {missing}"


def test_root_and_wave_subcommand_help_exits_zero() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    subcmds = [
        "detect-build-system",
        "gen-build-recipes",
        "verify-bench-readiness",
        "introspector-blockers",
        "fuzzbench-sbom",
        "format-profile",
        "release-gate",
    ]
    for sc in subcmds:
        result = runner.invoke(app, [sc, "--help"])
        assert result.exit_code == 0, f"{sc} --help exited {result.exit_code}: {result.output}"