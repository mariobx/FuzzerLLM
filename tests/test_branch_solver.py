"""Tests for fuzzer_llm.verification.branch_solver (M249)."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from fuzzer_llm.verification.branch_solver import (
    DirectedSolveReport,
    SolvedSeed,
    extract_branch_predicates,
    solve_file_for_seeds,
    solve_predicates_to_seeds,
    write_solved_seeds,
)

# ---------------------------------------------------------------------------
# 1. C predicate extraction with target-line slicing
# ---------------------------------------------------------------------------


def test_extract_c_predicates_and_target_line_slicing() -> None:
    src = (
        "int parse(const unsigned char *data, int size) {\n"
        "    if (size < 16) return 0;\n"
        '    if (memcmp(data, "LOCUS26!", 8) != 0) return 0;\n'
        "    if ((data[8] ^ 0x5A) == 0x3F)\n"
        "        return -1;\n"
        "    int a = data[9], b = data[10];\n"
        "    if (a + b == 0x1337)\n"
        "        return -2;\n"
        "    unsigned int expected_crc = 0xDEADBEEF;\n"
        "    if (crc32(data, size - 4) == expected_crc)\n"
        "        return 1;\n"
        "    return 0;\n"
        "}\n"
    )
    src += "\n" * max(0, 25 - src.count("\n"))
    src += 'if (memcmp(data, "LATER999", 8) == 0) { /* beyond target */ }\n'

    preds = extract_branch_predicates(src, language="c", target_line=20)

    assert len(preds) > 0, "should find at least one predicate"
    kinds = {p.kind for p in preds}

    # magic_bytes with LOCUS26!
    magic_preds = [p for p in preds if p.kind == "magic_bytes"]
    assert any("LOCUS26!" in str(p.parameters) for p in magic_preds), (
        f"Expected LOCUS26! in magic_bytes params, got {[p.parameters for p in magic_preds]}"
    )

    # length_bound with min_len >= 16
    lb_preds = [p for p in preds if p.kind == "length_bound"]
    assert any(
        p.parameters.get("min_len", p.parameters.get("value", 0)) >= 16
        for p in lb_preds
    ), f"Expected length bound >= 16, got {[p.parameters for p in lb_preds]}"

    # xor_mask
    assert "xor_mask" in kinds, f"Missing xor_mask; kinds={kinds}"

    # linear_sum (a + b == 0x1337)
    assert "linear_sum" in kinds or "equality_int" in kinds, (
        f"Missing linear_sum/equality_int; kinds={kinds}"
    )

    # crc32_check
    assert "crc32_check" in kinds, f"Missing crc32_check; kinds={kinds}"

    # LATER999 must NOT appear (it's beyond target_line=20)
    all_params = json.dumps([p.parameters for p in preds])
    assert "LATER999" not in all_params, "Predicate from beyond target_line leaked!"


# ---------------------------------------------------------------------------
# 2. Python / Rust / Go predicate extraction
# ---------------------------------------------------------------------------


def test_extract_python_rust_go_predicates() -> None:
    py_src = (
        'def parse(data):\n'
        '    if not data.startswith(b"PYHDR"):\n'
        "        return None\n"
        "    if len(data) < 12:\n"
        "        return None\n"
        "    return data[12:]\n"
    )
    py_preds = extract_branch_predicates(py_src, language="python")
    assert len(py_preds) >= 1, f"Python: expected predicates, got {py_preds}"
    py_kinds = {p.kind for p in py_preds}
    assert "magic_bytes" in py_kinds or "string_prefix" in py_kinds, (
        f"Python missing magic/prefix; kinds={py_kinds}"
    )

    rs_src = (
        "fn parse(data: &[u8]) -> Option<&[u8]> {\n"
        '    if !data.starts_with(b"RSHDR") {\n'
        "        return None;\n"
        "    }\n"
        "    Some(&data[5..])\n"
        "}\n"
    )
    rs_preds = extract_branch_predicates(rs_src, language="rust")
    assert len(rs_preds) >= 1, f"Rust: expected predicates, got {rs_preds}"

    go_src = (
        "func parse(data []byte) ([]byte, error) {\n"
        '    if !bytes.HasPrefix(data, []byte("GOHDR")) {\n'
        "        return nil, fmt.Errorf(\"bad header\")\n"
        "    }\n"
        "    return data[5:], nil\n"
        "}\n"
    )
    go_preds = extract_branch_predicates(go_src, language="go")
    assert len(go_preds) >= 1, f"Go: expected predicates, got {go_preds}"


# ---------------------------------------------------------------------------
# 3. solve_predicates_to_seeds produces valid magic / xor / crc32 seeds
# ---------------------------------------------------------------------------


def test_solve_predicates_produces_valid_magic_xor_and_crc32_seeds() -> None:
    src = (
        "int parse(const unsigned char *data, int size) {\n"
        "    if (size < 16) return 0;\n"
        '    if (memcmp(data, "LOCUS26!", 8) != 0) return 0;\n'
        "    if ((data[8] ^ 0x5A) == 0x3F)\n"
        "        return -1;\n"
        "    int a = data[9], b = data[10];\n"
        "    if (a + b == 0x1337)\n"
        "        return -2;\n"
        "    unsigned int expected_crc = 0xDEADBEEF;\n"
        "    if (crc32(data, size - 4) == expected_crc)\n"
        "        return 1;\n"
        "    return 0;\n"
        "}\n"
    )

    preds = extract_branch_predicates(src, language="c")
    seeds = solve_predicates_to_seeds(preds, max_seeds=8)

    assert len(seeds) >= 1, "Expected at least one solved seed"

    # At least one seed starts with b"LOCUS26!" and has length >= 16
    valid_seed_found = False
    for seed in seeds:
        if seed.payload[:8] == b"LOCUS26!" and len(seed.payload) >= 16:
            valid_seed_found = True
            # Verify trailing 4-byte CRC32 (IEEE 802.3 via zlib.crc32)
            payload = seed.payload
            body = payload[:-4]
            expected = zlib.crc32(body) & 0xFFFFFFFF
            be_val = struct.unpack(">I", payload[-4:])[0]
            le_val = struct.unpack("<I", payload[-4:])[0]
            assert be_val == expected or le_val == expected, (
                f"CRC mismatch: stored BE={be_val:#x} LE={le_val:#x}, "
                f"expected={expected:#x}"
            )
            break

    assert valid_seed_found, (
        "No seed starts with b'LOCUS26!' and has length >= 16; "
        f"seeds={[s.payload[:16].hex() for s in seeds]}"
    )

    # to_dict() must be JSON-serializable
    for seed in seeds:
        d = seed.to_dict()
        json.dumps(d)  # should not raise


# ---------------------------------------------------------------------------
# 4. solve_file_for_seeds + write_solved_seeds path-traversal guard
# ---------------------------------------------------------------------------


def test_solve_file_and_write_solved_seeds_safe_names(tmp_path: Path) -> None:
    c_source = (
        "int check(const unsigned char *data, int size) {\n"
        "    if (size < 16) return 0;\n"
        '    if (memcmp(data, "SAFETY!", 8) != 0) return 0;\n'
        "    unsigned int crc = 0x12345678;\n"
        "    if (crc32(data, size - 4) == crc)\n"
        "        return 1;\n"
        "    return 0;\n"
        "}\n"
    )
    c_file = tmp_path / "parser.c"
    c_file.write_text(c_source)

    report = solve_file_for_seeds(c_file)
    assert isinstance(report, DirectedSolveReport)
    assert report.language == "c", f"Expected language='c', got {report.language!r}"
    assert len(report.seeds) >= 1, "Expected at least one seed from file solver"

    # Path-traversal guard: inject a malicious name
    evil_seed = SolvedSeed(
        name="../../evil/name",
        payload=b"EVILPAYLOAD",
        satisfied_predicates=[],
        solver_backend="algebraic",
        notes="path traversal test",
    )
    out_dir = tmp_path / "output"
    out_dir.mkdir()

    written = write_solved_seeds([evil_seed], out_dir)
    assert len(written) >= 1, "write_solved_seeds should return at least one path"

    for p in written:
        resolved = p.resolve()
        assert resolved.is_relative_to(out_dir.resolve()), (
            f"Path traversal! {resolved} escapes {out_dir.resolve()}"
        )


# ---------------------------------------------------------------------------
# 5. Live bwrap-guarded end-to-end seed verification
# ---------------------------------------------------------------------------

_CHECK_C_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uint32_t crc_table[256];
static int crc_table_ready = 0;

static void build_crc_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_table_ready = 1;
}

static uint32_t compute_crc32(const unsigned char *data, size_t len) {
    if (!crc_table_ready) build_crc_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = crc_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

int main(void) {
    unsigned char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), stdin);
    if (n < 16) return 1;
    if (memcmp(buf, "SOLV2026", 8) != 0) return 1;

    uint32_t expected = compute_crc32(buf, n - 4);
    uint32_t be_val, le_val;
    memcpy(&be_val, buf + n - 4, 4);
    be_val = __builtin_bswap32(be_val);
    memcpy(&le_val, buf + n - 4, 4);

    if (be_val != expected && le_val != expected) return 1;

    printf("DEEP_BRANCH_REACHED\n");
    return 0;
}
"""


def test_live_solved_seed_punches_through_c_magic_and_crc32_in_bwrap(
    tmp_path: Path,
) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not available")
    if shutil.which("bwrap") is None:
        pytest.skip("bwrap not available")

    # Write and compile the C checker
    check_c = tmp_path / "check.c"
    check_c.write_text(_CHECK_C_SOURCE)

    check_bin = tmp_path / "check"
    result = subprocess.run(
        ["clang", "-O1", "-o", str(check_bin), str(check_c)],
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Compilation failed:\n{result.stderr.decode()}"

    # Solve predicates from the checker source
    report = solve_file_for_seeds(check_c)
    assert len(report.seeds) >= 1, "Solver produced no seeds for check.c"

    # Feed each seed into the compiled binary inside bwrap
    reached = False
    for idx, seed in enumerate(report.seeds):
        seed_file = tmp_path / f"seed_{idx}.bin"
        seed_file.write_bytes(seed.payload)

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
            "--bind", str(tmp_path), "/work",
            "--proc", "/proc",
            "--dev", "/dev",
            "/work/check", f"/work/{seed_file.name}",
        ]

        try:
            with open(seed_file, "rb") as sf:
                proc = subprocess.run(
                    cmd,
                    stdin=sf,
                    capture_output=True,
                    timeout=10,
                )
        except (subprocess.TimeoutExpired, OSError):
            continue

        if b"DEEP_BRANCH_REACHED" in proc.stdout:
            reached = True
            break

    assert reached, (
        "No solved seed triggered DEEP_BRANCH_REACHED in the bwrap-guarded binary. "
        f"Tried {len(report.seeds)} seeds."
    )
