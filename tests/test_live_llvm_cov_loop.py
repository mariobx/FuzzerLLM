"""Live LLVM coverage feedback loop test.

Proves that clang -fprofile-instr-generate -fcoverage-mapping + bwrap +
llvm-profdata + llvm-cov export + llvm_cov_feedback.py strictly increases
measured LLVM line coverage.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.verification.llvm_cov_feedback import (
    analyze_llvm_cov_gaps,
    parse_llvm_cov_json,
    write_llvm_cov_feedback,
)

TARGET_C = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static volatile int sink = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        sink += 1;
        return 0;
    }
    if (memcmp(data, "COVG", 4) == 0) {
        sink += 2;
        if (size >= 8 && memcmp(data + 4, "2026", 4) == 0) {
            sink += 4;
        }
    }
    return 0;
}
"""


def _run_bwrap_cov(work: Path, corpus_name: str, profraw_name: str) -> None:
    """Run the fuzzer inside bwrap with zero network access."""
    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work), "/work",
        "--proc", "/proc",
        "--dev", "/dev",
        "--setenv", "LLVM_PROFILE_FILE", f"/work/{profraw_name}",
        "/work/target_cov",
        f"/work/{corpus_name}",
        "-runs=0",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, f"bwrap failed: {res.stderr}"


def _collect_line_hits(
    work: Path, profraw_name: str, profdata_name: str
) -> dict[int, int]:
    """Merge profraw, export coverage, and return line hits for target.c."""
    merge_cmd = [
        "llvm-profdata", "merge", "-sparse",
        str(work / profraw_name),
        "-o", str(work / profdata_name),
    ]
    res = subprocess.run(merge_cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, f"llvm-profdata merge failed: {res.stderr}"

    export_cmd = [
        "llvm-cov", "export", "--format=text",
        f"-instr-profile={work / profdata_name}",
        str(work / "target_cov"),
    ]
    res = subprocess.run(export_cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, f"llvm-cov export failed: {res.stderr}"

    parsed = parse_llvm_cov_json(json.loads(res.stdout))
    key = next((k for k in parsed if k.endswith("target.c")), None)
    assert key is not None, f"target.c not found in coverage keys: {list(parsed)}"
    return parsed[key]


def test_live_llvm_cov_feedback_loop_increases_branch_coverage(tmp_path: Path) -> None:
    """STRICT: zero-skip after tool check; coverage must strictly increase."""
    for tool in ("clang", "llvm-profdata", "llvm-cov", "bwrap"):
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} not found in PATH")

    # Step 2: write target.c
    target_c = tmp_path / "target.c"
    target_c.write_text(TARGET_C, encoding="utf-8")

    # Step 3: compile with coverage instrumentation
    compile_cmd = [
        "clang", "-g", "-O0",
        "-fsanitize=fuzzer",
        "-fprofile-instr-generate",
        "-fcoverage-mapping",
        str(target_c),
        "-o", str(tmp_path / "target_cov"),
    ]
    res = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, f"clang compile failed: {res.stderr}"

    # Step 6: Round 1 — baseline coverage
    corpus_v1 = tmp_path / "corpus_v1"
    corpus_v1.mkdir()
    (corpus_v1 / "seed_0").write_bytes(b"AAAA")

    _run_bwrap_cov(tmp_path, "corpus_v1", "round1.profraw")
    hits1 = _collect_line_hits(tmp_path, "round1.profraw", "round1.profdata")
    covered_before = sum(1 for c in hits1.values() if c > 0)

    # Step 7: analyze gaps and synthesize seeds
    plan = analyze_llvm_cov_gaps(target_c, hits1, max_seeds=12)
    assert len(plan.gaps) >= 1, "expected at least one uncovered gap"
    assert len(plan.synthesized_seeds) >= 1, "expected at least one synthesized seed"

    # Step 8: write feedback seeds
    written = write_llvm_cov_feedback(plan, tmp_path / "fb")
    assert written["seeds_written"] >= 1, "expected at least one seed written"
    seed_files = written["seed_files"]
    assert any(
        (tmp_path / "fb" / sf).stat().st_size >= 4 for sf in seed_files
    ), "expected at least one non-empty seed file (>= 4 bytes)"

    # Step 9: Round 2 — coverage with feedback seeds
    corpus_v2 = tmp_path / "corpus_v2"
    corpus_v2.mkdir()
    shutil.copy2(corpus_v1 / "seed_0", corpus_v2 / "seed_0")
    for sf in seed_files:
        shutil.copy2(tmp_path / "fb" / sf, corpus_v2 / Path(sf).name)

    _run_bwrap_cov(tmp_path, "corpus_v2", "round2.profraw")
    hits2 = _collect_line_hits(tmp_path, "round2.profraw", "round2.profdata")
    covered_after = sum(1 for c in hits2.values() if c > 0)

    # Step 10: STRICT assertion — coverage must strictly increase
    assert covered_after > covered_before, (
        f"coverage did not increase: before={covered_before}, after={covered_after}"
    )
