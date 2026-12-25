import json
from pathlib import Path

import pytest

from fuzzer_llm.verification.crash_replay_matrix import (
    classify_repro_verdict,
    run_crash_replay_matrix,
)

BUGGY_SOURCE = b"""#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size >= 4 && memcmp(Data, "BOOM", 4) == 0) {
        __builtin_trap();
    }
    return 0;
}
"""

FIXED_SOURCE = b"""#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    (void)Data;
    (void)Size;
    return 0;
}
"""


def _compile_fuzzer_target(source: bytes, dest: Path) -> Path:
    import shutil
    import subprocess

    if shutil.which("clang") is None:
        pytest.fail("clang is not available on PATH")

    src_path = dest.with_suffix(".c")
    src_path.write_bytes(source)

    result = subprocess.run(
        [
            "clang",
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            str(src_path),
            "-o",
            str(dest),
        ],
        capture_output=True,
    )
    if result.returncode != 0:
        pytest.fail(
            "clang compilation failed:\n"
            f"stdout: {result.stdout.decode(errors='replace')}\n"
            f"stderr: {result.stderr.decode(errors='replace')}"
        )

    if not dest.exists():
        pytest.fail("clang did not produce the expected binary")

    return dest


def test_permission_error_without_danger_flag(tmp_path: Path) -> None:
    binary = tmp_path / "b"
    pov = tmp_path / "p"

    with pytest.raises(PermissionError) as exc_info:
        run_crash_replay_matrix(
            {"asan": binary},
            pov,
            dangerously_execute_created_code=False,
        )

    assert "dangerously_execute_created_code" in str(exc_info.value)


def test_live_bwrap_deterministic_vs_unreproducible_builds(tmp_path: Path) -> None:
    buggy_bin = _compile_fuzzer_target(BUGGY_SOURCE, tmp_path / "buggy_asan")
    fixed_bin = _compile_fuzzer_target(FIXED_SOURCE, tmp_path / "fixed_asan")

    pov_path = tmp_path / "pov.bin"
    pov_path.write_bytes(b"BOOM")

    report = run_crash_replay_matrix(
        {"buggy_asan": buggy_bin, "fixed_asan": fixed_bin},
        pov_path,
        trials=3,
        dangerously_execute_created_code=True,
    )

    assert report.overall_verdict == "DETERMINISTIC"

    summaries = {summary.build_label: summary for summary in report.builds}
    assert set(summaries) == {"buggy_asan", "fixed_asan"}

    buggy = summaries["buggy_asan"]
    assert buggy.crashes_observed == 3
    assert buggy.trials_run == 3
    assert buggy.repro_rate_pct == 100.0
    assert buggy.verdict == "DETERMINISTIC"

    fixed = summaries["fixed_asan"]
    assert fixed.crashes_observed == 0
    assert fixed.repro_rate_pct == 0.0
    assert fixed.verdict == "UNREPRODUCIBLE"

    json.dumps(report.to_dict())

    markdown = report.to_markdown()
    assert "DETERMINISTIC" in markdown


def test_classify_repro_verdict_flaky_cases() -> None:
    assert classify_repro_verdict(2, 5) == "FLAKY"
    assert classify_repro_verdict(5, 5) == "DETERMINISTIC"
    assert classify_repro_verdict(0, 5) == "UNREPRODUCIBLE"
    assert classify_repro_verdict(0, 0) == "UNREPRODUCIBLE"
