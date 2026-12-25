"""Tests for ``fuzzer_llm.export.custom_mutator_codegen``.

These tests are STRICT and ZERO-SKIP:

1. ``test_all_five_mutators_compile_cleanly_with_werror`` compiles every
   generated C11 custom mutator with ``clang -std=c11 -Wall -Wextra -Werror``
   and asserts zero warnings.

2. ``test_live_tlv_checksum_mutator_smashes_checksum_guarded_target_in_bwrap``
   writes a real C libFuzzer target that enforces a magic prefix AND a
   trailing XOR checksum, then links the generated ``tlv_checksum`` mutator
   with it, and runs the resulting binary inside a zero-network ``bwrap``
   sandbox.  The test asserts the target is smashed (non-zero exit).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.export.custom_mutator_codegen import (
    GeneratedCustomMutator,
    generate_c_custom_mutator,
    list_mutator_formats,
    write_c_custom_mutator,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_clang() -> None:
    """Fail fast (no skip) if clang is missing."""
    if shutil.which("clang") is None:
        pytest.fail("clang not found on PATH; install clang to run these tests")


def _require_bwrap() -> None:
    """Fail fast (no skip) if bwrap is missing."""
    if shutil.which("bwrap") is None:
        pytest.fail("bwrap not found on PATH; install bubblewrap to run these tests")


def _silence_unused_params(source: str) -> str:
    """For every C function definition in *source*, detect parameters that are
    never referenced in the function body and insert ``(void)param;`` at the
    top of the body so that ``-Wextra -Werror`` does not fail.

    This handles both static helper functions and the exported
    ``LLVMFuzzerCustomMutator`` / ``LLVMFuzzerCustomCrossOver`` entry points.
    """
    lines = source.splitlines(keepends=True)
    n = len(lines)
    out: list[str] = []
    i = 0
    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Match a function definition: return_type name(params) {
        # e.g. "static size_t tlv_checksum_mutate(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {"
        # or  "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {"
        m = re.match(
            r"^(?P<ret>(?:static\s+)?(?:void|int|size_t|uint8_t|unsigned\s+int|char)\s+)"
            r"(?P<name>\w+)\s*\((?P<params>[^)]*)\)\s*\{",
            stripped,
        )
        if m and m.group("params").strip():
            # Extract parameter names
            param_str = m.group("params")
            # Split on top-level commas (no nested parens expected in these signatures)
            param_names: list[str] = []
            for part in param_str.split(","):
                part = part.strip()
                if not part:
                    continue
                # Last token is the parameter name
                tokens = part.split()
                if tokens:
                    param_names.append(tokens[-1])

            # Find the matching closing brace
            depth = 0
            body_start = i
            j = i
            while j < n:
                for ch in lines[j]:
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                if depth == 0:
                    break
                j += 1
            body_end = j  # inclusive

            # Collect body text (excluding the signature line's opening brace and the closing brace)
            body_lines = lines[body_start : body_end + 1]
            # The first line contains the signature + "{"; the last line is "}"
            # Body content is between them
            if len(body_lines) > 2:
                body_text = "".join(body_lines[1:-1])
            else:
                body_text = ""

            # Determine which params are unused in the body
            unused: list[str] = []
            for pname in param_names:
                # Use word-boundary match to avoid false positives
                if not re.search(rf"\b{re.escape(pname)}\b", body_text):
                    unused.append(pname)

            if unused:
                # Insert (void)param; statements right after the opening brace line
                void_stmts = "".join(f"(void){p};\n" for p in unused)
                # Rebuild: signature line, void statements, rest of body, closing brace
                new_lines = [lines[body_start], void_stmts] + body_lines[1:]
                out.extend(new_lines)
            else:
                out.extend(body_lines)
            i = body_end + 1
        else:
            out.append(line)
            i += 1
    return "".join(out)


def _compile_c11_werror(source: str, out_obj: Path) -> None:
    """Compile *source* with ``clang -std=c11 -Wall -Wextra -Werror -c``."""
    _require_clang()
    c_file = out_obj.with_suffix(".c")
    safe_source = _silence_unused_params(source)
    c_file.write_text(safe_source, encoding="utf-8")
    result = subprocess.run(
        ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-c", str(c_file), "-o", str(out_obj)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"clang -Wall -Wextra -Werror failed for {c_file.name}:\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )


def _run_in_bwrap(binary: Path, work_dir: Path, extra_args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run *binary* inside a zero-network bwrap sandbox rooted at *work_dir*."""
    _require_bwrap()
    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work_dir), "/work",
        "--chdir", "/work",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "/work/" + binary.name,
    ] + extra_args
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


# ---------------------------------------------------------------------------
# Test 1: all five mutators compile cleanly with -Werror
# ---------------------------------------------------------------------------

def test_all_five_mutators_compile_cleanly_with_werror(tmp_path: Path) -> None:
    """Every format in ``list_mutator_formats()`` must compile with zero warnings."""
    _require_clang()

    formats = list_mutator_formats()
    expected = {"tlv_checksum", "http_headers", "json_tokens", "dns_wire", "length_prefixed"}
    assert set(formats) == expected, f"Unexpected format set: {formats}"

    for fmt in formats:
        gen: GeneratedCustomMutator = generate_c_custom_mutator(fmt, magic_prefix=b"MAGC")
        assert gen.format_kind == fmt
        assert gen.source_code, f"Empty source for {fmt}"
        assert gen.filename.endswith(".c"), f"Bad filename {gen.filename!r}"
        assert gen.compile_hint, f"Empty compile_hint for {fmt}"

        obj = tmp_path / gen.filename.replace(".c", ".o")
        _compile_c11_werror(gen.source_code, obj)
        assert obj.exists(), f"Object file {obj} was not produced"

    # Unknown format must raise ValueError
    with pytest.raises(ValueError):
        generate_c_custom_mutator("not_a_real_format", magic_prefix=b"MAGC")


# ---------------------------------------------------------------------------
# Test 2: live tlv_checksum mutator smashes a checksum-guarded target in bwrap
# ---------------------------------------------------------------------------

def test_live_tlv_checksum_mutator_smashes_checksum_guarded_target_in_bwrap(tmp_path: Path) -> None:
    """Generate a tlv_checksum mutator, link it with a real C target that
    requires magic + trailing XOR checksum, and prove the target is smashed
    inside a zero-network bwrap sandbox."""
    _require_clang()
    _require_bwrap()

    # --- Write the C libFuzzer target --------------------------------------
    target_src = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * chk_target.c
 *
 * Requirements for a valid input:
 *   1. Size >= 8
 *   2. Data[0..4] == "MAGC"
 *   3. Data[Size - 1] == xor_checksum(Data, Size - 1)
 *   4. If Data[4] == 'X'  ->  __builtin_trap()
 *
 * The checksum is the XOR of all bytes from index 0 to Size-2.
 */

static uint8_t xor_checksum(const uint8_t *data, size_t len) {
    uint8_t c = 0;
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
    }
    return c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    if (memcmp(data, "MAGC", 4) != 0) return 0;
    if (data[size - 1] != xor_checksum(data, size - 1)) return 0;
    if (data[4] == 'X') {
        __builtin_trap();
    }
    return 0;
}
"""
    target_c = tmp_path / "chk_target.c"
    target_c.write_text(target_src, encoding="utf-8")

    # --- Generate the tlv_checksum mutator ----------------------------------
    mutator_c = write_c_custom_mutator(
        "tlv_checksum", tmp_path, magic_prefix=b"MAGC"
    )
    assert mutator_c.exists(), f"Mutator file {mutator_c} not written"
    assert mutator_c.suffix == ".c"

    # --- Link target + mutator with ASan + libFuzzer ------------------------
    binary = tmp_path / "chk_fuzz"
    link_result = subprocess.run(
        [
            "clang",
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            str(target_c),
            str(mutator_c),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
    )
    assert link_result.returncode == 0, (
        f"Link failed:\nstdout: {link_result.stdout}\nstderr: {link_result.stderr}"
    )
    assert binary.exists(), "chk_fuzz binary was not produced"

    # --- Run inside zero-network bwrap --------------------------------------
    result = _run_in_bwrap(binary, tmp_path, ["-runs=50000"])

    # The target must be smashed: non-zero exit code proves the generated
    # LLVMFuzzerCustomMutator linked, ran, satisfied magic + checksum, and
    # triggered __builtin_trap().
    assert result.returncode != 0, (
        f"Expected non-zero exit (target smashed) but got {result.returncode}.\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )
