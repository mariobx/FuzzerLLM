"""Tests for fuzzer_llm.verification.concolic_constraint_solver."""

from __future__ import annotations

import json
import struct
import subprocess
import zlib
from pathlib import Path

from fuzzer_llm.verification.concolic_constraint_solver import (
    BufferConstraint,
    solve_buffer_constraints,
    verify_buffer_constraints,
)


def test_solves_simultaneous_magic_endian_arithmetic_and_crc32() -> None:
    constraints = [
        BufferConstraint(kind="magic_bytes", offset=0, value=b"TLV9"),
        BufferConstraint(kind="u16_be", offset=4, value=0x000A),
        BufferConstraint(kind="u32_le", offset=6, value=0xDEADBEEF),
        BufferConstraint(kind="byte_eq", offset=10, value=0x42),
        BufferConstraint(kind="byte_sum", offset=10, span_start=11, value=0xA0),
        BufferConstraint(kind="crc32_be", offset=16, span_start=0, span_end=16),
    ]
    solved = solve_buffer_constraints(constraints, base_length=20)
    assert solved.satisfiable is True
    assert solved.conflicts == []
    assert solved.satisfied_count == len(constraints)
    ok, errs = verify_buffer_constraints(solved.payload, constraints)
    assert ok is True
    assert errs == []
    assert struct.unpack(">I", solved.payload[16:20])[0] == (zlib.crc32(solved.payload[:16]) & 0xFFFFFFFF)
    json.dumps(solved.to_dict(), default=lambda o: o.hex() if isinstance(o, bytes) else str(o))


def test_detects_contradictory_constraints() -> None:
    constraints = [
        BufferConstraint(kind="byte_eq", offset=0, value=0x41),
        BufferConstraint(kind="byte_eq", offset=0, value=0x42),
    ]
    solved = solve_buffer_constraints(constraints, base_length=16)
    assert solved.satisfiable is False
    assert len(solved.conflicts) >= 1


def test_live_bwrap_crc32_target_smashed_in_single_seed(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    corpus = work / "corpus"
    corpus.mkdir()

    target_c = work / "target.c"
    target_c.write_text(
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "static uint32_t crc32_ieee(const uint8_t *d, size_t n) {\n"
        "    uint32_t c = 0xFFFFFFFFu;\n"
        "    for (size_t i = 0; i < n; i++) {\n"
        "        c ^= d[i];\n"
        "        for (int k = 0; k < 8; k++)\n"
        "            c = (c >> 1) ^ (0xEDB88320u & (-(c & 1)));\n"
        "    }\n"
        "    return c ^ 0xFFFFFFFFu;\n"
        "}\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "    if (Size < 20) return 0;\n"
        "    if (memcmp(Data, \"CRC!\", 4) != 0) return 0;\n"
        "    if (Data[4] != 0x13 || Data[5] != 0x37) return 0;\n"
        "    if ((uint8_t)(Data[6] + Data[7]) != 0x99) return 0;\n"
        "    uint32_t expect = crc32_ieee(Data, 16);\n"
        "    uint32_t got = ((uint32_t)Data[16] << 24) | ((uint32_t)Data[17] << 16) | ((uint32_t)Data[18] << 8) | (uint32_t)Data[19];\n"
        "    if (expect != got) return 0;\n"
        "    __builtin_trap();\n"
        "    return 0;\n"
        "}\n"
    )

    constraints = [
        BufferConstraint(kind="magic_bytes", offset=0, value=b"CRC!"),
        BufferConstraint(kind="byte_eq", offset=4, value=0x13),
        BufferConstraint(kind="byte_eq", offset=5, value=0x37),
        BufferConstraint(kind="byte_sum", offset=6, span_start=7, value=0x99),
        BufferConstraint(kind="crc32_be", offset=16, span_start=0, span_end=16),
    ]
    solved = solve_buffer_constraints(constraints, base_length=20)
    assert solved.satisfiable is True
    (corpus / "solved_seed.bin").write_bytes(solved.payload)

    fuzz_bin = work / "fuzz_bin"
    compile_proc = subprocess.run(
        ["clang", "-fsanitize=fuzzer,address", "-g", "-O1", str(target_c), "-o", str(fuzz_bin)],
        capture_output=True,
        text=True,
    )
    assert compile_proc.returncode == 0, compile_proc.stderr

    cmd = [
        "bwrap",
        "--unshare-all", "--unshare-net", "--die-with-parent",
        "--cap-drop", "ALL", "--clearenv",
        "--proc", "/proc", "--dev", "/dev",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work), "/work",
        "--chdir", "/work",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "--setenv", "LSAN_OPTIONS", "detect_leaks=0",
        "/work/fuzz_bin",
        "/work/corpus",
        "-runs=10",
        "-artifact_prefix=/work/",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert proc.returncode != 0
    assert any(work.glob("crash-*")) or "SUMMARY:" in proc.stderr or "Deadly signal" in proc.stderr
