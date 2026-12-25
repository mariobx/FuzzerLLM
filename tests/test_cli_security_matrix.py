import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_every_registered_cli_command_help_exits_zero():
    """
    Ensures every registered command in the Typer app provides a valid --help output.
    Verifies the command registry meets the minimum required scale.
    """
    runner = CliRunner()
    
    registered_cmds = sorted(
        {
            (c.name or c.callback.__name__.replace("_", "-"))
            for c in app.registered_commands
            if c.name or c.callback is not None
        }
        | {g.name for g in app.registered_groups if g.name}
    )
    
    # Requirement: Assert at least 25 commands are registered
    required_commands = {
        "fuzz", "arena", "arena-bridge", "doctor", "bench", "boost", "cifuzz", 
        "rust-audit", "stateful", "introspect", "bug-transfer", "grammar-seeds", 
        "cluster-crashes", "ci-gate", "monitor", "diff-oracle", "cov-feedback", 
        "grade-harness", "seed-bank", "campaign-health", "minimize-corpus", 
        "readiness", "synth-regression", "compare-db"
    }
    
    assert len(registered_cmds) >= 25, f"Expected at least 25 commands, found {len(registered_cmds)}"
    
    # Check that the specific required commands are actually in the registry
    missing = required_commands - set(registered_cmds)
    assert not missing, f"Missing required commands in registry: {missing}"

    # Run --help for every single registered command
    for cmd in registered_cmds:
        result = runner.invoke(app, [cmd, "--help"])
        assert result.exit_code == 0, f"Command '{cmd}' failed with --help (exit code {result.exit_code})"
        assert len(result.stdout.strip()) > 0, f"Command '{cmd}' --help produced empty stdout"

def test_all_execution_commands_refuse_without_danger_flag(tmp_path):
    """
    Verifies the double-opt-in security contract: commands that could execute 
    arbitrary/generated code must fail unless the danger flag is explicitly provided.
    """
    runner = CliRunner()
    danger_flag = "--dangerously-execute-created-code"

    # 1. fuzzerllm bench (without --plan and without danger flag)
    res_bench = runner.invoke(app, ["bench"])
    assert res_bench.exit_code != 0, "bench should refuse execution without danger flag"
    assert danger_flag in res_bench.output or "danger" in res_bench.output.lower(), f"Expected danger gate message, got: {res_bench.output!r}"

    # 2. fuzzerllm minimize-corpus <in> <out> --binary <fake_bin>
    in_dir = tmp_path / "in_dir"
    in_dir.mkdir()
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    fake_bin = tmp_path / "fake_bin"
    fake_bin.touch(mode=0o755)
    
    res_min = runner.invoke(app, ["minimize-corpus", str(in_dir), str(out_dir), "--binary", str(fake_bin)])
    assert res_min.exit_code != 0, "minimize-corpus should refuse execution without danger flag"
    assert danger_flag in res_min.output or "danger" in res_min.output.lower(), f"Expected danger gate message, got: {res_min.output!r}"

    # 3. fuzzerllm diff-oracle <fake_a> <fake_b> <in>
    fake_a = tmp_path / "fake_a"
    fake_b = tmp_path / "fake_b"
    fake_a.touch()
    fake_b.touch()
    res_diff = runner.invoke(app, ["diff-oracle", str(fake_a), str(fake_b), str(in_dir)])
    assert res_diff.exit_code != 0, "diff-oracle should refuse execution without danger flag"
    assert danger_flag in res_diff.output or "danger" in res_diff.output.lower(), f"Expected danger gate message, got: {res_diff.output!r}"

    # 4. fuzzerllm arena <fake_manifest> (without --replay and without danger flag)
    fake_manifest = tmp_path / "fake_manifest"
    fake_manifest.touch()
    res_arena = runner.invoke(app, ["arena", str(fake_manifest)])
    assert res_arena.exit_code != 0, "arena should refuse execution without danger flag"
    assert danger_flag in res_arena.output or "danger" in res_arena.output.lower(), f"Expected danger gate message, got: {res_arena.output!r}"

def test_zero_src_prefix_imports_and_no_hardcoded_secrets():
    """
    Enforces import hygiene (no absolute 'src.' imports) and scans for 
    hardcoded secrets or personal paths in the source tree.
    """
    search_dirs = [REPO_ROOT / "src", REPO_ROOT / "tests"]
    
    import_patterns = [
        re.compile(r"^(from\s+src\.fuzzer_llm|import\s+src\.fuzzer_llm)"),
    ]
    
    secret_patterns = [
        re.compile(r"/home/" + "mario"),
        re.compile(r"sk-ant-"),
        re.compile(r"sk-proj-"),
        re.compile(r"hf_"),
    ]

    for directory in search_dirs:
        if not directory.exists():
            continue
            
        for py_file in directory.rglob("*.py"):
            with open(py_file, encoding="utf-8") as f:
                lines = f.readlines()
                
            for line_no, line in enumerate(lines, 1):
                clean_line = line.strip()
                
                if not clean_line or clean_line.startswith("#") or "test_zero_src_prefix_imports" in clean_line:
                    continue

                # 1. Check Import Hygiene
                for imp_pat in import_patterns:
                    if imp_pat.search(clean_line):
                        pytest.fail(f"Illegal 'src.' import found in {py_file}:{line_no} -> {clean_line}")

                # 2. Check Secrets/Hardcoded Paths (only in src/ to avoid test data noise)
                if "src/" in str(py_file):
                    for sec_pat in secret_patterns:
                        if sec_pat.search(clean_line):
                            pytest.fail(f"Hardcoded secret or personal path found in {py_file}:{line_no} -> {clean_line}")

def test_visualizer_remains_strictly_decoupled_from_arena():
    """
    Ensures the visualizer component does not leak dependencies or references 
    to the Arena server/web components, maintaining strict architectural separation.
    """
    visualizer_dir = REPO_ROOT / "src" / "fuzzer_llm" / "visualizer"
    if not visualizer_dir.is_dir():
        pytest.fail(f"Visualizer directory not found: {visualizer_dir}")

    forbidden_terms = [
        "arena-server",
        "fuzzerllm-arena",
        "arena/web",
    ]

    for py_file in visualizer_dir.rglob("*.py"):
        with open(py_file, encoding="utf-8") as f:
            content = f.read()
            for term in forbidden_terms:
                if term in content:
                    pytest.fail(f"Visualizer decoupling violation: '{term}' found in {py_file}")
