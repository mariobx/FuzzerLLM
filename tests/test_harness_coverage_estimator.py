import json
import time
from pathlib import Path

from fuzzer_llm.verification.harness_coverage_estimator import (
    estimate_directory_coverage_ceiling,
    estimate_source_complexity,
)


def test_estimates_trivial_vs_complex_targets_and_directory_ranking(tmp_path: Path) -> None:
    # 1. Simple C helper
    trivial_content = "int add(int a, int b) { return a + b; }"
    trivial_file = tmp_path / "trivial.c"
    trivial_file.write_text(trivial_content)

    # 2. Complex C parser (25+ decision points)
    # We use a loop to generate many decision points to ensure we hit COMPLEX/DEEP_PARSER
    complex_lines = ["// Parser logic"]
    for i in range(30):
        complex_lines.append(f"if (condition_{i} && flag_{i}) {{ /* branch {i} */ }}")
        complex_lines.append(f"else if (case_{i}) {{ }}")
    complex_content = "\n".join(complex_lines)
    complex_file = tmp_path / "parser.c"
    complex_file.write_text(complex_content)

    # Run directory estimation
    report = estimate_directory_coverage_ceiling(tmp_path)

    # Assertions
    assert report.files_analyzed == 2
    assert len(report.targets) == 2

    # Find targets by filename
    trivial_est = next(t for t in report.targets if "trivial.c" in t.file_path)
    complex_est = next(t for t in report.targets if "parser.c" in t.file_path)

    # Trivial checks
    assert trivial_est.difficulty_tier == "TRIVIAL"
    assert trivial_est.cyclomatic_complexity == 1

    # Complex checks
    assert complex_est.difficulty_tier in ("COMPLEX", "DEEP_PARSER")
    assert complex_est.estimated_edges > trivial_est.estimated_edges
    assert complex_est.recommended_duration_secs >= 30

    # Ranking check (Complex should be first due to higher edges)
    assert report.targets[0].file_path == str(complex_file)

    # Serialization checks
    report_dict = report.to_dict()
    assert json.dumps(report_dict) is not None
    assert len(report.to_markdown()) > 0


def test_redos_adversarial_60kb_line_safe() -> None:
    # Create a massive line that could trigger ReDoS in naive regex engines
    # "if (" + 60,000 'A's + 50 NUL bytes
    adversarial_input = "if (" + ("A" * 60_000) + ("\x00" * 50)

    start_time = time.perf_counter()
    estimate_source_complexity(adversarial_input, file_path="adversarial.c")
    end_time = time.perf_counter()

    # Ensure it finishes in < 0.5s
    assert (end_time - start_time) < 0.5
