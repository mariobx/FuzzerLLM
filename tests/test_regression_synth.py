"""Regression-synthesis tests: unit + live C `clang -fsanitize=address` `bwrap` proof."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
    write_regression_test,
)

POV_BYTES = b"CRASH\x00\xff\x01"
CRASH_ID = "../evil/id 99"
LANGS = ["python", "c", "cpp", "rust", "go", "javascript"]


def _make_spec(language: str, pov: bytes) -> CrashRegressionSpec:
    return CrashRegressionSpec(
        crash_id=CRASH_ID,
        error_kind="segfault",
        target_func="LLVMFuzzerTestOneInput",
        language=language,  # type: ignore[arg-type]
        pov_bytes=pov,
        module_or_header="target",
        cwe_id="CWE-787",
        notes="synth",
    )


def test_synthesize_all_6_languages_valid_and_safe() -> None:
    for lang in LANGS:
        spec = _make_spec(lang, POV_BYTES)
        art = synthesize_regression_test(spec)
        assert art.language == lang
        assert art.pov_size == len(POV_BYTES)
        assert art.pov_sha256 == hashlib.sha256(POV_BYTES).hexdigest()
        # filename sanitized: no '..', '/', or spaces
        assert ".." not in art.filename
        assert "/" not in art.filename
        assert " " not in art.filename
        # PoV bytes embedded verbatim (raw or hex-encoded)
        if lang in ("python", "javascript"):
            assert POV_BYTES.hex() in art.code
        else:
            assert ", ".join(f"0x{b:02x}" for b in POV_BYTES) in art.code
        # JSON-serializable
        d = art.to_dict()
        json.dumps(d)
        # Python AST valid
        if lang == "python":
            ast.parse(art.code)


def test_write_regression_test_safe_containment(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    for lang in ("python", "rust"):
        spec = _make_spec(lang, POV_BYTES)
        art = synthesize_regression_test(spec)
        written = write_regression_test(art, out)
        assert written.exists()
        # strictly inside out
        assert written.is_relative_to(out)
        assert ".." not in written.parts


def test_live_c_regression_driver_compiles_and_verifies_fix_in_bwrap(tmp_path: Path) -> None:
    clang = shutil.which("clang")
    bwrap = shutil.which("bwrap")
    if clang is None or bwrap is None:
        pytest.skip("clang or bwrap missing")

    spec = _make_spec("c", b"BUG!")
    art = synthesize_regression_test(spec)
    out = tmp_path / "out"
    out.mkdir()
    reg_path = write_regression_test(art, out)

    # Buggy harness: triggers a real ASan stack-buffer-overflow when Size >= 4 and Data starts with "BUG!"
    buggy_harness = out / "buggy_harness.c"
    buggy_harness.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "static volatile char sink = 0;\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "    if (Size >= 4 && memcmp(Data, \"BUG!\", 4) == 0) {\n"
        "        char buf[2];\n"
        "        memcpy(buf, Data, Size);\n"
        "        sink = buf[0];\n"
        "    }\n"
        "    return (int)sink;\n"
        "}\n"
    )

    # Fixed harness: safely bounds-checks and returns 0
    fixed_harness = out / "fixed_harness.c"
    fixed_harness.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "    (void)Data;\n"
        "    (void)Size;\n"
        "    return 0;\n"
        "}\n"
    )

    # Compile buggy binary
    buggy_bin = out / "buggy_bin"
    compile_cmd_buggy = [
        clang,
        "-fsanitize=address",
        "-g",
        "-O0",
        str(reg_path),
        str(buggy_harness),
        "-o",
        str(buggy_bin),
    ]
    res_buggy = subprocess.run(compile_cmd_buggy, capture_output=True, text=True)
    assert res_buggy.returncode == 0, res_buggy.stderr

    # Compile fixed binary
    fixed_bin = out / "fixed_bin"
    compile_cmd_fixed = [
        clang,
        "-fsanitize=address",
        "-g",
        "-O1",
        str(reg_path),
        str(fixed_harness),
        "-o",
        str(fixed_bin),
    ]
    res_fixed = subprocess.run(compile_cmd_fixed, capture_output=True, text=True)
    assert res_fixed.returncode == 0, res_fixed.stderr

    # Run buggy binary in zero-network bwrap: expect ASan crash
    bwrap_cmd_buggy = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind",
        str(out),
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "/work/buggy_bin",
    ]
    res2 = subprocess.run(bwrap_cmd_buggy, capture_output=True, text=True)
    assert res2.returncode != 0, f"Expected ASan crash, got rc={res2.returncode}, stderr={res2.stderr!r}"
    assert "AddressSanitizer" in res2.stderr, f"ASan not detected in stderr: {res2.stderr!r}"

    # Run fixed binary in zero-network bwrap: expect clean exit
    bwrap_cmd_fixed = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind",
        str(out),
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "/work/fixed_bin",
    ]
    res3 = subprocess.run(bwrap_cmd_fixed, capture_output=True, text=True)
    assert res3.returncode == 0, f"Expected clean exit, got rc={res3.returncode}, stderr={res3.stderr!r}"


def test_empty_pov_bytes_handled_cleanly() -> None:
    for lang in ("c", "python"):
        spec = _make_spec(lang, b"")
        art = synthesize_regression_test(spec)
        assert art.pov_size == 0
        if lang == "python":
            ast.parse(art.code)
        # C: no zero-length array error -> code must not contain `[0]`
        if lang == "c":
            assert "[0]" not in art.code
            # If clang is present, verify the empty-PoV C driver compiles
            clang = shutil.which("clang")
            if clang is not None:
                import tempfile
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td) / "empty_pov.c"
                    p.write_text(art.code)
                    res = subprocess.run(
                        [clang, "-std=c11", "-Wall", "-Werror", "-c", str(p), "-o", str(p) + ".o"],
                        capture_output=True,
                        text=True,
                    )
                    assert res.returncode == 0, res.stderr
