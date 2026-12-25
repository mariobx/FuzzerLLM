import json
from pathlib import Path

import pytest

from fuzzer_llm.verification.harness_ab_bench import (
    HarnessAbReport,
    parse_libfuzzer_stats,
    run_harness_ab_in_bwrap,
)

BASELINE_C_SOURCE = """\
#include <stddef.h>

int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
    (void)Data;
    (void)Size;
    return 0;
}
"""

CANDIDATE_C_SOURCE = """\
#include <stddef.h>
#include <stdint.h>

static volatile int g_sink = 0;

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size == 0) return 0;
    switch (Data[0] & 7) {
        case 0: g_sink += 1; break;
        case 1: g_sink += 2; break;
        case 2: g_sink += 3; break;
        case 3: g_sink += 4; break;
        case 4: g_sink += 5; break;
        case 5: g_sink += 6; break;
        default:
            if (Size > 4) g_sink += 7;
            else g_sink += 8;
            break;
    }
    return 0;
}
"""


def test_permission_error_without_danger_flag(tmp_path: Path) -> None:
    baseline_c = tmp_path / "baseline.c"
    candidate_c = tmp_path / "candidate.c"
    baseline_c.write_text(BASELINE_C_SOURCE)
    candidate_c.write_text(CANDIDATE_C_SOURCE)

    with pytest.raises(PermissionError):
        run_harness_ab_in_bwrap(
            baseline_c,
            candidate_c,
            dangerously_execute_created_code=False,
        )


def test_live_bwrap_candidate_harness_beats_baseline_harness(tmp_path: Path) -> None:
    baseline_c = tmp_path / "baseline.c"
    candidate_c = tmp_path / "candidate.c"
    baseline_c.write_text(BASELINE_C_SOURCE)
    candidate_c.write_text(CANDIDATE_C_SOURCE)

    rep = run_harness_ab_in_bwrap(
        baseline_c,
        candidate_c,
        max_runs=500,
        timeout_secs=15.0,
        dangerously_execute_created_code=True,
    )

    assert isinstance(rep, HarnessAbReport)
    assert rep.baseline.compiled is True
    assert rep.candidate.compiled is True
    assert rep.candidate.peak_cov > rep.baseline.peak_cov
    assert rep.candidate.peak_ft > rep.baseline.peak_ft
    assert rep.verdict == "CANDIDATE_WINS"

    payload = rep.to_dict()
    assert isinstance(payload, dict)
    json.dumps(payload)

    markdown = rep.to_markdown()
    assert isinstance(markdown, str)
    assert "CANDIDATE_WINS" in markdown


def test_parse_libfuzzer_stats_realistic_and_malformed() -> None:
    cov, ft, total_execs, execs_per_sec = parse_libfuzzer_stats(
        "#1024 NEW cov: 42 ft: 99 corp: 8/64b exec/s: 512"
    )
    assert (cov, ft, total_execs, execs_per_sec) == (42, 99, 1024, 512.0)

    for corrupt in ("", "garbage with no stats", "\x00", "cov: ft: execs:"):
        assert parse_libfuzzer_stats(corrupt) == (0, 0, 0, 0.0)
