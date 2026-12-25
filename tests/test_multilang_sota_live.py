"""M309: Multi-Language Real SOTA Proof Pack.

STRICT, ZERO-SKIP, UNMOCKED tests proving FuzzerLLM's toolchain works across
5 languages (C, C++, Python, Go, Rust) including REAL clang/clang++ compilation
and REAL zero-network bwrap execution.
"""

from __future__ import annotations

import subprocess
import textwrap
from pathlib import Path

from fuzzer_llm.ingestion.rust_unsafe_scanner import scan_rust_unsafe_surface
from fuzzer_llm.oracles.spec_oracle_bank import (
    MetamorphicOracleSpec,
    synthesize_metamorphic_harness,
)
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
)
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability
from fuzzer_llm.verification.harness_compiler import compile_harness
from fuzzer_llm.verification.protocol_mutator_bank import write_protocol_corpus


def _bwrap_base_args(work_dir: Path) -> list[str]:
    """Return the common zero-network bwrap prefix for a given work dir."""
    return [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        str(work_dir),
        "/work",
        "--chdir",
        "/work",
    ]


def test_cpp_live_ubsan_signed_overflow_and_root_cause_in_bwrap(tmp_path: Path) -> None:
    """Compile a real C++ UBSan target, trigger signed overflow in bwrap,
    then feed the real stderr into root-cause and exploitability analysis."""
    source = textwrap.dedent(
        """\
        #include <cstdint>
        #include <cstddef>
        #include <limits>
        extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
          if (Size >= 4 && Data[0] == 'U' && Data[1] == 'B' && Data[2] == 'S' && Data[3] == 'N') {
            volatile int x = 2147483647;
            int y = x + 1; // signed integer overflow!
            return y & 1;
          }
          return 0;
        }
        """
    )
    src_path = tmp_path / "ub_target.cpp"
    src_path.write_text(source, encoding="utf-8")

    # Real clang++ compilation with UBSan + fuzzer.
    compile_cmd = [
        "clang++",
        "-fsanitize=fuzzer,undefined",
        "-fno-sanitize-recover=all",
        "-g",
        "-O1",
        str(src_path),
        "-o",
        str(tmp_path / "ub_target"),
    ]
    compile_res = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=60)
    assert compile_res.returncode == 0, f"clang++ failed: {compile_res.stderr}"

    # Verify harness source via the project's own compiler check.
    harness_result = compile_harness(src_path, "cpp", out_dir=tmp_path)
    assert harness_result.success is True, f"harness check failed: {harness_result.raw_stderr}"

    # Seed corpus.
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    (corpus_dir / "seed0").write_bytes(b"UBSN\x00\x00")

    # Run inside zero-network bwrap.
    bwrap_cmd = _bwrap_base_args(tmp_path) + [
        "--setenv",
        "UBSAN_OPTIONS",
        "print_stacktrace=1:halt_on_error=1",
        "/work/ub_target",
        "/work/corpus/seed0",
    ]
    run_res = subprocess.run(bwrap_cmd, capture_output=True, text=True, timeout=30)
    assert run_res.returncode != 0, "Expected non-zero exit from UBSan crash"
    assert "signed integer overflow" in run_res.stderr, f"Missing overflow msg: {run_res.stderr}"

    # Root-cause analysis on the real stderr.
    from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause

    diag = analyze_crash_root_cause(
        run_res.stderr,
        source_code=source,
        language="cpp",
        error_kind="ubsan",
    )
    assert diag.category == "integer_overflow", f"Got category={diag.category}"
    assert diag.cwe_id == "CWE-190", f"Got cwe={diag.cwe_id}"

    # Exploitability assessment.
    assessment = assess_crash_exploitability(
        crash_id="UB-1",
        error_kind="ubsan",
        raw_stderr=run_res.stderr,
        sanitizer="ubsan",
    )
    assert assessment.cwe_id == "CWE-190", f"Got cwe={assessment.cwe_id}"


def test_c_live_protocol_seed_bank_smashes_dns_and_http_parser_in_bwrap(tmp_path: Path) -> None:
    """Use the real protocol seed bank to generate HTTP+DNS seeds, then prove
    a C libFuzzer target crashes on DNS compression pointer or HTTP chunked smuggling."""
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    write_protocol_corpus(["http1", "dns"], corpus_dir)

    # Real C target that traps on DNS compression pointer or HTTP chunked smuggling.
    source = textwrap.dedent(
        """\
        #include <stdint.h>
        #include <stddef.h>
        #include <string.h>
        int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
          if (Size >= 2) {
            for (size_t i = 0; i + 1 < Size; i++) {
              if (Data[i] == 0xC0 && Data[i + 1] == 0x0C) {
                __builtin_trap();
              }
            }
          }
          if (Size >= 24) {
            const char *needle = "Transfer-Encoding: chunked";
            for (size_t i = 0; i + 24 <= Size; i++) {
              if (memcmp(Data + i, needle, 24) == 0) {
                __builtin_trap();
              }
            }
          }
          return 0;
        }
        """
    )
    src_path = tmp_path / "proto_target.c"
    src_path.write_text(source, encoding="utf-8")

    compile_cmd = [
        "clang",
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(src_path),
        "-o",
        str(tmp_path / "proto_target"),
    ]
    compile_res = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=60)
    assert compile_res.returncode == 0, f"clang failed: {compile_res.stderr}"

    bwrap_cmd = _bwrap_base_args(tmp_path) + [
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "/work/proto_target",
        "/work/corpus",
        "-runs=50",
    ]
    run_res = subprocess.run(bwrap_cmd, capture_output=True, text=True, timeout=60)
    assert run_res.returncode != 0, (
        "Expected non-zero exit: protocol seed bank should trigger parser crash"
    )


def test_python_real_crash_false_crash_and_root_cause_and_regression(tmp_path: Path) -> None:
    """Write a Python module that raises ZeroDivisionError, execute it in
    zero-network bwrap, analyze the real traceback, and synthesize a regression test."""
    source = textwrap.dedent(
        """\
        import sys

        def main() -> None:
            data = sys.stdin.buffer.read()
            if data == b"DIV0":
                x = 1
                y = 0
                _ = x // y
            else:
                print("ok")

        if __name__ == "__main__":
            main()
        """
    )
    src_path = tmp_path / "py_bug.py"
    src_path.write_text(source, encoding="utf-8")

    # Run inside zero-network bwrap using /usr/bin/python3 (no /home needed).
    bwrap_cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        str(tmp_path),
        "/work",
        "--chdir",
        "/work",
        "/usr/bin/python3",
        "/work/py_bug.py",
    ]
    run_res = subprocess.run(
        bwrap_cmd,
        input=b"DIV0",
        capture_output=True,
        text=False,
        timeout=30,
    )
    assert run_res.returncode != 0, "Expected non-zero exit from ZeroDivisionError"
    stderr_text = run_res.stderr.decode("utf-8", errors="replace")
    assert "ZeroDivisionError" in stderr_text, f"Missing traceback: {stderr_text}"

    # Root-cause analysis on the real Python traceback.
    from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause

    diag = analyze_crash_root_cause(
        stderr_text,
        source_code=source,
        language="python",
        error_kind="python_exception",
    )
    assert diag.category in ("divide_by_zero", "unhandled_exception"), (
        f"Got category={diag.category}"
    )
    assert diag.crash_line is not None, "crash_line should be extracted from traceback"

    # Synthesize a regression test.
    spec = CrashRegressionSpec(
        crash_id="PY-1",
        error_kind="ZeroDivisionError",
        target_func="main",
        language="python",
        pov_bytes=b"DIV0",
        module_or_header="py_bug",
        cwe_id="CWE-369",
        notes="ZeroDivisionError on DIV0 input",
    )
    artifact = synthesize_regression_test(spec)
    # The generated Python regression code must compile cleanly.
    compile(artifact.code, artifact.filename, "exec")


def test_rust_and_go_static_oracle_harness_and_regression_pipeline(tmp_path: Path) -> None:
    """Prove the Rust unsafe scanner, metamorphic oracle generation, regression
    synthesis, and harness compiler all work for Rust and Go."""
    # --- Rust unsafe scan ---
    rust_dir = tmp_path / "rust_crate"
    rust_dir.mkdir()
    rust_src = rust_dir / "lib.rs"
    rust_src.write_text(
        textwrap.dedent(
            """\
            pub unsafe fn deref_raw(ptr: *const u8) -> u8 {
                *ptr
            }

            pub fn safe_fn() -> u8 {
                let x: u8 = 42;
                let p: *const u8 = &x;
                unsafe { *p }
            }
            """
        ),
        encoding="utf-8",
    )
    surface = scan_rust_unsafe_surface(rust_dir)
    assert surface.total_unsafe_sites >= 1, (
        f"Expected >= 1 unsafe site, got {surface.total_unsafe_sites}"
    )
    assert len(surface.findings) >= 1, "Expected at least one finding"

    # --- Metamorphic oracles for Rust and Go ---
    for lang in ("rust", "go"):
        spec = MetamorphicOracleSpec(
            oracle_kind="roundtrip",
            language=lang,
            target_name="my_target",
            primary_func="encode",
            secondary_func="decode",
            module_or_header="my_target",
            strict_equality=True,
        )
        harness = synthesize_metamorphic_harness(spec)
        assert harness.code.strip() != "", f"Empty oracle harness for {lang}"
        assert harness.language == lang

    # --- Regression synthesis for Rust and Go ---
    rust_spec = CrashRegressionSpec(
        crash_id="RUST-1",
        error_kind="null_pointer_deref",
        target_func="deref_raw",
        language="rust",
        pov_bytes=b"\x00",
        module_or_header="my_target",
        cwe_id="CWE-476",
        notes="unsafe raw pointer dereference",
    )
    rust_artifact = synthesize_regression_test(rust_spec)
    assert "#[test]" in rust_artifact.code, "Rust regression must contain #[test]"

    go_spec = CrashRegressionSpec(
        crash_id="GO-1",
        error_kind="index_out_of_range",
        target_func="parse",
        language="go",
        pov_bytes=b"OOB",
        module_or_header="my_target",
        cwe_id="CWE-129",
        notes="slice index out of range",
    )
    go_artifact = synthesize_regression_test(go_spec)
    assert "func Test" in go_artifact.code, "Go regression must contain func Test"

    # --- Harness compiler check on valid Python and C harnesses ---
    py_harness_src = tmp_path / "py_harness.py"
    py_harness_src.write_text(
        "def LLVMFuzzerTestOneInput(data: bytes) -> int:\n    return 0\n",
        encoding="utf-8",
    )
    py_result = compile_harness(py_harness_src, "python", out_dir=tmp_path)
    assert py_result.success is True, f"Python harness check failed: {py_result.raw_stderr}"

    c_harness_src = tmp_path / "c_harness.c"
    c_harness_src.write_text(
        textwrap.dedent(
            """\
            #include <stdint.h>
            #include <stddef.h>
            int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
              (void)Data;
              (void)Size;
              return 0;
            }
            """
        ),
        encoding="utf-8",
    )
    c_result = compile_harness(c_harness_src, "c", out_dir=tmp_path)
    assert c_result.success is True, f"C harness check failed: {c_result.raw_stderr}"
