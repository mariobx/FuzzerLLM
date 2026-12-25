"""Tests for fuzzer_llm.verification.harness_compiler."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from fuzzer_llm.verification.harness_compiler import (
    compile_harness,
    parse_compiler_diagnostics,
    smoke_run_compiled_binary,
)


def test_parse_compiler_diagnostics_c_rust_go_hints() -> None:
    # C: unknown type name 'size_t' -> stddef.h hint
    c_stderr = "target.c:5:49: error: unknown type name 'size_t'"
    diags = parse_compiler_diagnostics(c_stderr, "c")
    assert len(diags) >= 1
    d = diags[0]
    assert d.line == 5
    assert d.severity == "error"
    assert "stddef.h" in d.fix_hint

    # C: undeclared library function 'memcpy' -> string.h hint
    c_stderr2 = "h.c:9:5: error: call to undeclared library function 'memcpy'"
    diags2 = parse_compiler_diagnostics(c_stderr2, "c")
    assert len(diags2) >= 1
    assert "string.h" in diags2[0].fix_hint

    # Rust: E0425 cannot find value
    rust_stderr = "error[E0425]: cannot find value `x` in this scope\n --> src/lib.rs:12:9"
    diags3 = parse_compiler_diagnostics(rust_stderr, "rust")
    assert len(diags3) >= 1
    assert diags3[0].line == 12
    assert diags3[0].severity == "error"


def test_compile_python_valid_and_syntax_error(tmp_path: Path) -> None:
    # Valid Python harness
    valid_py = tmp_path / "valid.py"
    valid_py.write_text("def main():\n    print('ok')\n")
    res = compile_harness(valid_py, "python", out_dir=tmp_path)
    assert res.success is True
    assert res.diagnostics == []

    # Broken Python syntax
    broken_py = tmp_path / "broken.py"
    broken_py.write_text("def foo(:\n pass\n")
    res2 = compile_harness(broken_py, "python", out_dir=tmp_path)
    assert res2.success is False
    assert len(res2.diagnostics) >= 1
    assert res2.repair_prompt_snippet != ""


def test_live_compile_c_harness_error_hint_and_fix_and_bwrap_smoke(tmp_path: Path) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not available")
    if shutil.which("bwrap") is None:
        pytest.skip("bwrap not available")

    # Broken C harness missing #include <stddef.h>
    broken_c = tmp_path / "broken.c"
    broken_c.write_text(
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }\n"
    )
    res = compile_harness(broken_c, "c", out_dir=tmp_path)
    assert res.success is False
    assert any("stddef.h" in d.fix_hint or "stdint.h" in d.fix_hint for d in res.diagnostics)

    # Valid C harness
    valid_c = tmp_path / "valid.c"
    valid_c.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }\n"
    )
    res2 = compile_harness(valid_c, "c", out_dir=tmp_path)
    assert res2.success is True
    assert Path(res2.output_binary).is_file()

    # Smoke run without dangerously_execute_created_code -> PermissionError
    with pytest.raises(PermissionError):
        smoke_run_compiled_binary(
            Path(res2.output_binary),
            work_dir=tmp_path,
            dangerously_execute_created_code=False,
        )

    # Smoke run with dangerously_execute_created_code=True -> exit_code 0, no crash
    result = smoke_run_compiled_binary(
        Path(res2.output_binary),
        work_dir=tmp_path,
        runs=5,
        dangerously_execute_created_code=True,
    )
    assert result["exit_code"] == 0
    assert result["crashed"] is False

    # Serialization checks
    json.dumps(res2.to_dict())
    res2.to_markdown()
