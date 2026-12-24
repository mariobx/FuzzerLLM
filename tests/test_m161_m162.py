from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.c_compile_helper import build_c_compile_argv, suggest_retry_flags
from fuzzer_llm.verification.js_bundle_resolver import rewrite_relative_requires


def test_build_c_compile_argv_and_retry_flags(tmp_path: Path) -> None:
    argv = build_c_compile_argv(
        compiler="clang",
        harness_arg="/work/f.c",
        out_bin_arg="/work/b",
        src_dir=tmp_path,
        in_sandbox=True,
    )
    assert "-o" in argv
    assert "/work/b" in argv
    assert "-I/src" in argv
    assert suggest_retry_flags("undefined reference to `floor'", []) == ["-lm"]
    assert suggest_retry_flags("undefined reference to `floor'", ["-lm"]) == []


def test_rewrite_relative_requires_and_traversal_block() -> None:
    assert rewrite_relative_requires("require('./lib/parse')") == "require('/src/lib/parse')"
    assert rewrite_relative_requires("require('fs')") == "require('fs')"
    assert rewrite_relative_requires("require('../../../etc/passwd')") == "require('../../../etc/passwd')"
    assert rewrite_relative_requires("require('../src_other/x')") == "require('../src_other/x')"
