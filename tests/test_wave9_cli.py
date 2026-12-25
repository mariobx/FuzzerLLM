import os
import sys

from typer.testing import CliRunner

# Ensure the project root is in sys.path so that 'fuzzer_llm' can be imported
# even if the package is not installed in the site-packages.
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from fuzzer_llm.cli.app import app
except ImportError:
    # Fallback for environments where the package structure might differ slightly
    # or if the import fails during collection.
    app = None


def test_patch_cli_refuses_without_danger_flag(tmp_path):
    """Verify patch command requires the danger flag to proceed."""
    from fuzzer_llm.cli.app import app

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"dummy_pov")
    diff = tmp_path / "fix.patch"
    diff.write_text("diff content")
    harness = "fuzz.c"

    runner = CliRunner()

    result = runner.invoke(
        app,
        [
            "patch",
            str(src_dir),
            "--harness",
            harness,
            "--pov",
            str(pov),
            "--diff",
            str(diff),
        ],
    )

    assert result.exit_code == 2
    assert "dangerously-execute-created-code" in result.output


def test_corpus_health_analytics_and_distill(tmp_path):
    """Verify corpus-health correctly identifies duplicates and distills them."""
    from fuzzer_llm.cli.app import app

    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    dist_dir = tmp_path / "dist"

    # Create 2 exact duplicates and 1 unique JSON
    content_a = b"duplicate_content"
    content_b = b'{"key": "unique"}'

    (corpus_dir / "file1.bin").write_bytes(content_a)
    (corpus_dir / "file2.bin").write_bytes(content_a)
    (corpus_dir / "file3.json").write_bytes(content_b)

    runner = CliRunner()

    result = runner.invoke(
        app,
        ["corpus-health", str(corpus_dir), "--distill-out", str(dist_dir)],
    )

    assert result.exit_code == 0
    assert "distilled:" in result.output
    # Original corpus should remain untouched (3 files)
    assert len(list(corpus_dir.iterdir())) == 3
    # Distilled directory should contain the unique set (2 files)
    assert len(list(dist_dir.iterdir())) == 2


def test_doctor_reports_arena_runtime():
    """Verify doctor command includes the arena_runtime check."""
    from fuzzer_llm.cli.doctor_cmd import run_doctor_checks

    report = run_doctor_checks()
    check_names = [c["name"] for c in report["checks"]]
    assert "arena_runtime" in check_names
