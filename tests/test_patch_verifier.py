"""Tests for src/fuzzer_llm/remediation/patch_verifier.py.

Covers CWE classification, safe unified-diff application (path-traversal
rejection), the dangerous-execution guard, and a real live
``clang -fsanitize=fuzzer,address`` + ``bwrap`` before/after PoV patch
verification proof.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from fuzzer_llm.remediation.patch_verifier import (
    apply_unified_diff_safely,
    classify_crash_cwe,
    export_remediation_report,
    run_pov_in_bwrap,
    verify_c_patch_against_pov,
)


# ---------------------------------------------------------------------------
# 1. CWE classification matrix
# ---------------------------------------------------------------------------
def test_classify_crash_cwe_matrix() -> None:
    # heap-buffer-overflow write -> CWE-787
    c = classify_crash_cwe("heap-buffer-overflow", "WRITE of size 4 at 0x...")
    assert c.cwe_id == "CWE-787"
    assert c.severity in ("critical", "high")

    # heap-buffer-overflow read -> CWE-125
    c = classify_crash_cwe("heap-buffer-overflow", "READ of size 4 at 0x...")
    assert c.cwe_id == "CWE-125"

    # heap-use-after-free -> CWE-416 critical
    c = classify_crash_cwe("heap-use-after-free", "freed memory access")
    assert c.cwe_id == "CWE-416"
    assert c.severity == "critical"

    # double-free -> CWE-415
    c = classify_crash_cwe("double-free", "double free detected")
    assert c.cwe_id == "CWE-415"

    # SEGV / null-dereference -> CWE-476
    c = classify_crash_cwe("SEGV", "segmentation fault")
    assert c.cwe_id == "CWE-476"
    c = classify_crash_cwe("null-dereference", "null pointer dereference")
    assert c.cwe_id == "CWE-476"

    # signed-integer-overflow -> CWE-190
    c = classify_crash_cwe("signed-integer-overflow", "signed integer overflow")
    assert c.cwe_id == "CWE-190"

    # ZeroDivisionError -> CWE-369
    c = classify_crash_cwe("ZeroDivisionError", "division by zero")
    assert c.cwe_id == "CWE-369"

    # RecursionError -> CWE-674
    c = classify_crash_cwe("RecursionError", "maximum recursion depth exceeded")
    assert c.cwe_id == "CWE-674"

    # unknown -> CWE-703 fallback
    c = classify_crash_cwe("mystery-error", "something odd")
    assert c.cwe_id == "CWE-703"


# ---------------------------------------------------------------------------
# 2. Path-traversal rejection in unified-diff application
# ---------------------------------------------------------------------------
def test_apply_unified_diff_blocks_path_traversal(tmp_path: Path) -> None:
    # Relative traversal outside tmp_path must be rejected.
    diff = (
        "--- a/../../etc/passwd\n"
        "+++ b/../../etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    ok, msg = apply_unified_diff_safely(tmp_path, diff)
    assert ok is False
    assert msg  # non-empty rejection reason
    # Nothing outside tmp_path was touched.
    assert not (tmp_path.parent / "etc" / "passwd").exists()

    # Absolute path must also be rejected.
    diff_abs = (
        "--- a//etc/passwd\n"
        "+++ b//etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    ok, msg = apply_unified_diff_safely(tmp_path, diff_abs)
    assert ok is False
    assert msg


# ---------------------------------------------------------------------------
# 3. Valid unified diff application
# ---------------------------------------------------------------------------
def test_apply_unified_diff_valid_patch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    bug = src / "bug.c"
    bug.write_text(
        "int main(void) {\n"
        "    int x = 1;\n"
        "    if (x > 10) {\n"
        "        return 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    diff = (
        "--- a/src/bug.c\n"
        "+++ b/src/bug.c\n"
        "@@ -2,5 +2,5 @@\n"
        "     int x = 1;\n"
        "-    if (x > 10) {\n"
        "+    if (x > 0) {\n"
        "         return 1;\n"
        "     }\n"
        "     return 0;\n"
    )
    ok, msg = apply_unified_diff_safely(tmp_path, diff)
    assert ok is True, msg
    content = bug.read_text()
    assert "if (x > 0)" in content
    assert "if (x > 10)" not in content


# ---------------------------------------------------------------------------
# 4. Dangerous-execution guard
# ---------------------------------------------------------------------------
def test_refuses_execution_without_danger_flag(tmp_path: Path) -> None:
    binary = tmp_path / "fuzz"
    binary.write_bytes(b"")
    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"BOOM")

    with pytest.raises(PermissionError):
        run_pov_in_bwrap(
            binary,
            pov,
            tmp_path,
            dangerously_execute_created_code=False,
        )

    with pytest.raises(PermissionError):
        verify_c_patch_against_pov(
            tmp_path,
            "fuzz.c",
            pov,
            "--- a/fuzz.c\n+++ b/fuzz.c\n@@ -1 +1 @@\n-x\n+y\n",
            dangerously_execute_created_code=False,
        )


# ---------------------------------------------------------------------------
# 5. Live bwrap C PoV before/after patch verification proof
# ---------------------------------------------------------------------------
def test_live_bwrap_c_pov_before_and_after_patch_verification(tmp_path: Path) -> None:
    if shutil.which("clang") is None or shutil.which("bwrap") is None:
        pytest.skip("clang or bwrap not available")

    source_dir = tmp_path / "c_proj"
    source_dir.mkdir()

    harness = source_dir / "fuzz_parser.c"
    harness.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    char buf[8];\n"
        "    if (size >= 4 && memcmp(data, \"BOOM\", 4) == 0) {\n"
        "        memcpy(buf, data, size);\n"
        "        return buf[0];\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )

    pov_path = tmp_path / "pov.bin"
    pov_path.write_bytes(b"BOOM" + b"A" * 32)

    reg1 = tmp_path / "reg1.bin"
    reg1.write_bytes(b"HELLO")
    reg2 = tmp_path / "reg2.bin"
    reg2.write_bytes(b"OK\x00\x01")

    patch_diff = (
        "--- a/fuzz_parser.c\n"
        "+++ b/fuzz_parser.c\n"
        "@@ -6,5 +6,6 @@\n"
        "     if (size >= 4 && memcmp(data, \"BOOM\", 4) == 0) {\n"
        "-        memcpy(buf, data, size);\n"
        "+        size_t n = size < sizeof(buf) ? size : sizeof(buf);\n"
        "+        memcpy(buf, data, n);\n"
        "         return buf[0];\n"
        "     }\n"
        "     return 0;\n"
    )

    result = verify_c_patch_against_pov(
        source_dir,
        "fuzz_parser.c",
        pov_path,
        patch_diff,
        dangerously_execute_created_code=True,
        regression_inputs=[reg1, reg2],
    )

    assert result.compile_before_ok is True
    assert result.before is not None and result.before.crashed is True
    assert result.classification.cwe_id in ("CWE-787", "CWE-125")
    assert result.patch_applied is True
    assert result.compile_after_ok is True
    assert result.after is not None and result.after.crashed is False
    assert result.regression_passed is True
    assert result.regression_total == 2
    assert result.regression_failures == 0
    assert result.verified is True

    # Source on disk must NOT have been mutated.
    on_disk = harness.read_text()
    assert "memcpy(buf, data, size);" in on_disk
    assert "size_t n = size < sizeof(buf)" not in on_disk

    out_dir = tmp_path / "out"
    json_path, md_path = export_remediation_report(result, out_dir, crash_id="boom_01")
    assert json_path.exists()
    assert md_path.exists()
    json_text = json_path.read_text()
    md_text = md_path.read_text()
    assert "CWE-787" in json_text or "CWE-125" in json_text
    assert "verified" in md_text.lower()
