"""M691: Wave Z Self-Fuzz v17 + Integration Tests."""

import json
import re
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_z_cmd import register_wave_z_cmds
from fuzzer_llm.target_ingestion.diff_target_selector import select_targets_from_unified_diff
from fuzzer_llm.verification.harness_bench_scorer import score_harness_directory


def test_harness_bench_scorer_directory_and_grades(tmp_path: Path) -> None:
    """Score two harnesses and verify ranking, grades, and network flags."""
    clean_src = "def TestOneInput(data: bytes):\n    assert len(data) >= 0\n"
    flaky_src = "import time, socket\ndef f(x):\n    socket.socket()\n    return time.time()\n"

    (tmp_path / "clean_harness.py").write_text(clean_src, encoding="utf-8")
    (tmp_path / "flaky_harness.py").write_text(flaky_src, encoding="utf-8")

    report = score_harness_directory(tmp_path)

    assert report.harnesses_scored == 2

    clean_entry = None
    flaky_entry = None
    for entry in report.entries:
        if "clean_harness" in entry.file_path:
            clean_entry = entry
        elif "flaky_harness" in entry.file_path:
            flaky_entry = entry

    assert clean_entry is not None, "clean harness entry not found"
    assert flaky_entry is not None, "flaky harness entry not found"

    # Clean harness should rank first (highest score)
    assert report.entries[0].file_path == clean_entry.file_path
    assert clean_entry.grade == "A"
    assert clean_entry.zero_network_ok is True

    # Flaky harness uses sockets -> network detected
    assert flaky_entry.zero_network_ok is False
    assert flaky_entry.overall_score < clean_entry.overall_score


def test_diff_target_selector_unified_diff_and_redos() -> None:
    """Verify multi-file diff targeting and ReDoS immunity."""
    diff_text = (
        "diff --git a/src/tlv.c b/src/tlv.c\n"
        "--- a/src/tlv.c\n"
        "+++ b/src/tlv.c\n"
        "@@ -10,7 +10,7 @@\n"
        " void parse(struct buf *b) {\n"
        "-    memcpy(dst, src, len);\n"
        "+    memcpy(dst, src, safe_len);\n"
        " }\n"
        "diff --git a/src/uri.rs b/src/uri.rs\n"
        "--- a/src/uri.rs\n"
        "+++ b/src/uri.rs\n"
        "@@ -20,7 +20,7 @@\n"
        "-    let decoded = percent_decode(input);\n"
        "+    let decoded = percent_decode_safe(input)?;\n"
        " }\n"
        "diff --git a/README.md b/README.md\n"
        "--- a/README.md\n"
        "+++ b/README.md\n"
        "@@ -1,3 +1,3 @@\n"
        "-# Project\n"
        "+# Project v2\n"
    )

    report = select_targets_from_unified_diff(diff_text)

    assert report.files_changed == 2
    assert len(report.targets) > 0

    # Parser/security hot targets should rank highest
    top_paths = [t.file_path for t in report.targets]
    assert any("tlv" in p or "uri" in p for p in top_paths)

    # README.md must be skipped (not a source file)
    assert not any("README" in p for p in top_paths)

    # ReDoS immunity: adversarial 100 KiB diff must complete in < 1 second
    adversarial_diff = (
        "diff --git a/a.c b/a.c\n"
        "+++ b/a.c\n"
        "@@ -1,1 +1,1 @@ "
        + "f" * 50000
        + "\n+"
        + "x" * 50000
        + "\n"
    )

    start = time.monotonic()
    select_targets_from_unified_diff(adversarial_diff)
    elapsed = time.monotonic() - start

    assert elapsed < 1.0, f"ReDoS suspected: took {elapsed:.3f}s"


def test_wave_z_cli_round_trips(tmp_path: Path) -> None:
    """Register wave Z commands and invoke them via CliRunner."""
    app = typer.Typer()
    register_wave_z_cmds(app)
    runner = CliRunner()

    # --- score-harness-suite ---
    harness_file = tmp_path / "sample_harness.py"
    harness_file.write_text(
        "def TestOneInput(data: bytes):\n    assert len(data) >= 0\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["score-harness-suite", str(tmp_path)])
    assert result.exit_code == 0, f"CLI failed: {result.output}"

    payload = json.loads(result.output)
    assert payload["harnesses_scored"] == 1

    # --- select-diff-targets ---
    diff_file = tmp_path / "sample.diff"
    diff_file.write_text(
        "diff --git a/src/parser.c b/src/parser.c\n"
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -1,3 +1,3 @@\n"
        "-memcpy(dst, src, n);\n"
        "+memcpy(dst, src, safe_n);\n",
        encoding="utf-8",
    )

    result2 = runner.invoke(app, ["select-diff-targets", str(diff_file)])
    assert result2.exit_code == 0, f"CLI failed: {result2.output}"

    payload2 = json.loads(result2.output)
    assert "targets" in payload2


def test_wave_z_novelty_card_antislop_and_mount() -> None:
    """Verify EnsembleNoveltyCard has no hex colors/dashes/innerHTML and is mounted."""
    novelty_path = Path("arena/web/src/components/EnsembleNoveltyCard.tsx")
    coverage_path = Path("arena/web/src/components/CoverageView.tsx")

    assert novelty_path.is_file(), f"Missing file: {novelty_path}"
    assert coverage_path.is_file(), f"Missing file: {coverage_path}"

    novelty_src = novelty_path.read_text(encoding="utf-8")
    coverage_src = coverage_path.read_text(encoding="utf-8")

    # Zero hex color literals (#RRGGBB or #RGB)
    hex_pattern = re.compile(r"#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?\b")
    hex_matches = hex_pattern.findall(novelty_src)
    assert len(hex_matches) == 0, f"Found hex color literals: {hex_matches}"

    # Zero em/en dashes
    assert "\u2014" not in novelty_src, "Em dash found in EnsembleNoveltyCard.tsx"
    assert "\u2013" not in novelty_src, "En dash found in EnsembleNoveltyCard.tsx"

    # Zero dangerouslySetInnerHTML
    assert "dangerouslySetInnerHTML" not in novelty_src, (
        "dangerouslySetInnerHTML found in EnsembleNoveltyCard.tsx"
    )

    # EnsembleNoveltyCard is imported and mounted in CoverageView
    assert "EnsembleNoveltyCard" in coverage_src, (
        "EnsembleNoveltyCard not referenced in CoverageView.tsx"
    )