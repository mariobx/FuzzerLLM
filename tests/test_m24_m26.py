"""Unit tests covering M24 thinking controls, M25 emitter normalization, and M26 semantic rules."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from fuzzer_llm.backends.c_cpp.emitter import render_c_cpp_source
from fuzzer_llm.backends.go.emitter import render_go_source
from fuzzer_llm.backends.js_ts.emitter import render_js_ts_source
from fuzzer_llm.backends.js_ts.validator import validate_js_ts_code
from fuzzer_llm.backends.rust.emitter import render_rust_source
from fuzzer_llm.backends.rust.validator import validate_rust_code
from fuzzer_llm.ir import HarnessSpec
from fuzzer_llm.multilang_pipeline import _extract_cpp_class_header_context, _strip_outer_entrypoint
from fuzzer_llm.system_config import SystemEnvironmentConfig


def test_thinking_control_config() -> None:
    cfg = SystemEnvironmentConfig()
    default_stage = cfg.resolve_stage_llm_config("synthesize", model="local/m")
    assert default_stage.disable_thinking is False
    assert default_stage.reasoning_effort is None
    default_kw = cfg.get_llm_kwargs(default_stage)
    assert "extra_body" not in default_kw
    assert "reasoning_effort" not in default_kw
    assert "response_format" not in default_kw

    stage = cfg.resolve_stage_llm_config(
        "synthesize", model="local/m", disable_thinking=True, reasoning_effort="low"
    )
    kw = cfg.get_llm_kwargs(stage)
    assert kw["extra_body"] == {"chat_template_kwargs": {"enable_thinking": False}}
    assert kw["reasoning_effort"] == "low"
    assert "response_format" not in kw

    env_cfg = SystemEnvironmentConfig(fuzzer_llm_disable_thinking=True)
    assert env_cfg.resolve_stage_llm_config("repair", model="local/m").disable_thinking is True
    assert (
        env_cfg.resolve_stage_llm_config("repair", model="local/m", disable_thinking=False).disable_thinking
        is False
    )


def test_emitter_normalization() -> None:
    c_spec = HarnessSpec(
        target_id="c:a.c:f:1",
        language="c",
        target_import_or_header="a.h",
        target_callable="f",
        extra_imports=["stdlib.h", "stdint.h", '#include "local.h"'],
        harness_body="f(data, size); return 0;",
    )
    c_src = render_c_cpp_source(c_spec)
    assert "#include <stdlib.h>" in c_src
    assert '#include "local.h"' in c_src
    assert c_src.count("#include <stdint.h>") == 1

    cpp_spec = HarnessSpec(
        target_id="cpp:a.hpp:f:1",
        language="cpp",
        target_import_or_header="a.hpp",
        target_callable="f",
        extra_imports=["string", "vector"],
        harness_body="f(data, size); return 0;",
    )
    cpp_src = render_c_cpp_source(cpp_spec)
    assert "#include <string>" in cpp_src
    assert "#include <vector>" in cpp_src

    rust_spec = HarnessSpec(
        target_id="rust:lib.rs:parse:1",
        language="rust",
        target_import_or_header="semver",
        target_callable="parse",
        extra_imports=["arbitrary::Unstructured", "use std::str", "libfuzzer_sys::fuzz_target"],
        harness_body="let _ = semver::parse(data);",
    )
    rust_src = render_rust_source(rust_spec)
    assert "use arbitrary::Unstructured;" in rust_src
    assert "use std::str;" in rust_src
    assert rust_src.count("use libfuzzer_sys::fuzz_target;") == 1

    go_spec = HarnessSpec(
        target_id="go:godotenv.go:Read:1",
        language="go",
        target_import_or_header=".",
        target_callable="Read",
        extra_imports=["os", '"fmt"'],
        harness_body='_ = fmt.Sprintf("%v", os.Getenv("X"))\n_ = Read(data)',
    )
    sym = SimpleNamespace(source_code="package godotenv\nfunc Read() {}", abs_path="/tmp/godotenv/godotenv.go")
    go_src = render_go_source(go_spec, symbol=sym)
    assert go_src.startswith("// Generated")
    assert "package godotenv\n" in go_src
    assert '"os"' in go_src
    assert '"fmt"' in go_src
    assert '"."' not in go_src

    js_spec = HarnessSpec(
        target_id="js:p.js:parse:1",
        language="js",
        target_import_or_header="./p",
        target_callable="parse",
        extra_imports=["@jazzer.js/core"],
        harness_body="const p = new FuzzedDataProvider(data);\nparse(p.consumeString(8));",
    )
    js_src = render_js_ts_source(js_spec)
    assert js_src.count('const { FuzzedDataProvider } = require("@jazzer.js/core");') == 1


def test_m26_rust_and_js_semantic_validators() -> None:
    rs_spec = HarnessSpec(
        target_id="rust:lib.rs:parse:1",
        language="rust",
        target_import_or_header="my_crate",
        target_callable="parse",
        harness_body="let _ = parse(data);",
    )
    bad_rs = (
        "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n"
        'fuzz_target!(|data: &[u8]| { let _ = crate::parse(data); assert!(true, "x {:?}"); });\n'
    )
    bad_rs_codes = {i.code for s in validate_rust_code(rs_spec, bad_rs).steps for i in s.issues}
    assert "cargo_fuzz_crate_path" in bad_rs_codes
    assert "rust_format_arg_mismatch" in bad_rs_codes

    good_rs = (
        "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n"
        'fuzz_target!(|data: &[u8]| { let v = 1; let _ = my_crate::parse(data); assert!(true, "x {v:?}"); });\n'
    )
    good_rs_codes = {i.code for s in validate_rust_code(rs_spec, good_rs).steps for i in s.issues}
    assert "cargo_fuzz_crate_path" not in good_rs_codes
    assert "rust_format_arg_mismatch" not in good_rs_codes

    js_spec = HarnessSpec(
        target_id="js:p.js:parse:1",
        language="js",
        target_import_or_header="./p",
        target_callable="parse",
        harness_body="parse(data);",
    )
    bad_js = 'module.exports.fuzz = function (data) { const n = provider.consumeIntegral(0, 2); parse(n); };\n'
    good_js = 'module.exports.fuzz = function (data) { const n = provider.consumeIntegralInRange(0, 2); parse(n); };\n'
    assert "jazzer_wrong_arity" in {i.code for s in validate_js_ts_code(js_spec, bad_js).steps for i in s.issues}
    assert "jazzer_wrong_arity" not in {i.code for s in validate_js_ts_code(js_spec, good_js).steps for i in s.issues}


def test_m26_pipeline_helpers(tmp_path: Path) -> None:
    assert (
        _strip_outer_entrypoint("c", "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }")
        == " return 0; "
    )
    header = tmp_path / "cpp" / "INIReader.h"
    header.parent.mkdir(parents=True)
    header.write_text(
        "class INIReader {\npublic:\n    INIReader(const std::string &filename);\n};\n",
        encoding="utf-8",
    )
    sym = SimpleNamespace(language="cpp", qualname="INIReader.Get", abs_path=str(header))
    ctx = _extract_cpp_class_header_context(sym, tmp_path, "cpp/INIReader.h")
    assert "INIReader(" in ctx
