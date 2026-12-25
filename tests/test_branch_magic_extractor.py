"""Unit + cross-validate `.dict` + LIVE bwrap proof for branch_magic_extractor."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from fuzzer_llm.verification.branch_magic_extractor import (
    analyze_directory_for_branch_seeds,
    analyze_source_for_branch_seeds,
)
from fuzzer_llm.verification.dict_optimizer import parse_fuzz_dict

C_SOURCE = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int fuzz(const unsigned char *Data, size_t Size) {
    if (Size < 16) return 0;
    if (memcmp(Data, "PROTO", 5) != 0) return 0;
    switch (Data[5]) {
        case 0x42: { volatile unsigned char x = Data[6]; (void)x; break; }
        case 0x51: { volatile unsigned char y = Data[7]; (void)y; break; }
        default: break;
    }
    unsigned long val = Data[8] | (Data[9] << 8) | (Data[10] << 16) | ((unsigned long)Data[11] << 24);
    if (val == 0xCAFEBABE) { volatile unsigned char z = Data[12]; (void)z; }
    return 0;
}
"""

PY_SOURCE = """
import re

def fuzz(data: bytes) -> None:
    if len(data) < 12:
        return
    if data[:4] != b"ZAP4":
        return
    match = re.compile(rb"^ZAP4([0-9A-Fa-f]{2})").match(data)
    if not match:
        return
"""

RUST_SOURCE = """
pub fn fuzz(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    if &data[0..4] != b"RUST" {
        return false;
    }
    match data[4] {
        0x5A => {}
        0x4B => {}
        _ => return false,
    }
    true
}
"""

TARGET_C = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
    if (Size < 12) return 0;
    if (memcmp(Data, "ZAP4", 4) != 0) return 0;
    switch (Data[4]) {
        case 0x5A: __builtin_trap();
        default: break;
    }
    return 0;
}
"""


def test_extracts_c_rust_python_branch_constraints_and_valid_dict(tmp_path: Path) -> None:
    report = analyze_source_for_branch_seeds(C_SOURCE, file_path="proto.c")

    assert report.files_scanned == 1
    assert len(report.constraints) >= 4
    assert len(report.seeds) >= 4
    assert len(report.dict_lines) >= 2

    assert any(b"PROTO" in s.payload for s in report.seeds)

    parsed, _invalid = parse_fuzz_dict("\n".join(report.dict_lines))
    assert parsed

    report.write_artifacts(tmp_path)
    assert (tmp_path / "branch_magic.dict").is_file()
    assert list((tmp_path / "seeds").glob("*.bin"))

    json.dumps(report.to_dict())
    assert report.to_markdown()


def test_directory_analysis_and_redos_adversarial_safety(tmp_path: Path) -> None:
    (tmp_path / "proto.c").write_text(C_SOURCE)
    (tmp_path / "target.py").write_text(PY_SOURCE)
    (tmp_path / "lib.rs").write_text(RUST_SOURCE)

    report = analyze_directory_for_branch_seeds(tmp_path)
    assert report.files_scanned >= 3
    assert report.constraints

    adversarial = "A" * 60_000 + "\x00" * 50
    start = time.perf_counter()
    analyze_source_for_branch_seeds(adversarial, file_path="huge.c")
    assert time.perf_counter() - start < 0.5


def test_live_bwrap_synthesized_branch_seeds_smash_guarded_target(tmp_path: Path) -> None:
    assert shutil.which("clang") is not None
    assert shutil.which("bwrap") is not None

    work = tmp_path / "work"
    corpus = work / "corpus"
    corpus.mkdir(parents=True)

    (work / "target.c").write_text(TARGET_C)

    report = analyze_source_for_branch_seeds(TARGET_C, file_path="target.c")
    report.write_artifacts(work)

    for seed in report.seeds:
        (corpus / f"seed_{seed.name}.bin").write_bytes(seed.payload)

    compile_result = subprocess.run(
        [
            "clang",
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            str(work / "target.c"),
            "-o",
            str(work / "fuzz_bin"),
        ],
        capture_output=True,
        text=True,
    )
    assert compile_result.returncode == 0, compile_result.stderr

    bwrap = shutil.which("bwrap")
    assert bwrap is not None

    cmd = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        str(work),
        "/work",
        "--chdir",
        "/work",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        "/work/fuzz_bin",
        "/work/corpus",
        "-runs=500",
        "-artifact_prefix=/work/",
    ]

    proc = subprocess.run(cmd, capture_output=True, text=True)

    assert proc.returncode != 0
    assert (
        any(work.glob("crash-*"))
        or "SUMMARY:" in proc.stderr
        or "Deadly signal" in proc.stderr
    )
