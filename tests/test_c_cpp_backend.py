"""Tests for M16 C and C++ static-only backends (libFuzzer / AFL++, 10 rules)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends.c_cpp import (
    CPP_VALID_FDP_METHODS,
    CFuzzBackend,
    CppFuzzBackend,
)
from fuzzer_llm.backends.c_cpp.validator import validate_c_cpp_code
from fuzzer_llm.ir import HarnessSpec
from fuzzer_llm.verification import verify_spec_statically


def _c_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "c:frame.c:decode_frame:5",
        "language": "c",
        "engine": "libfuzzer",
        "target_import_or_header": "frame.h",
        "target_callable": "decode_frame",
        "harness_body": "if (size < 4) return 0;\nuint8_t out[3];\ndecode_frame(data, size, out);\nreturn 0;\n",
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def _cpp_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "cpp:codec.hpp:parse_header:5",
        "language": "cpp",
        "engine": "libfuzzer",
        "target_import_or_header": "codec.hpp",
        "target_callable": "parse_header",
        "harness_body": (
            "FuzzedDataProvider fdp(data, size);\n"
            "auto buf = fdp.ConsumeRemainingBytes<uint8_t>();\n"
            "codec::parse_header(buf.data(), buf.size());\n"
            "return 0;\n"
        ),
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def test_c_and_cpp_emission_and_static_checks(tmp_path: Path) -> None:
    assert len(CPP_VALID_FDP_METHODS) == 16
    c_backend = CFuzzBackend()
    cpp_backend = CppFuzzBackend()

    c_hdr = tmp_path / "frame.h"
    c_hdr.write_text("#include <stdint.h>\n#include <stddef.h>\nint decode_frame(const uint8_t *data, size_t size, uint8_t *out);\n", encoding="utf-8")
    em1, rep1 = verify_spec_statically(c_backend, _c_spec(), None, [], tmp_path)
    em2, _ = verify_spec_statically(c_backend, _c_spec(), None, [], tmp_path)
    assert [e.content for e in em1] == [e.content for e in em2]
    assert rep1.overall_status == "CLEAN"
    assert rep1.calls_target is True

    afl_files = {e.rel_path: e.content for e in c_backend.emit_files(_c_spec(engine="aflpp"), None, [])}
    assert "afl-clang-fast" in afl_files["build.sh"]
    assert "afl-fuzz" in afl_files["run.sh"]

    # Missing external header should degrade to warning (never hard fail)
    _, cpp_rep = verify_spec_statically(cpp_backend, _cpp_spec(), None, [], tmp_path)
    assert cpp_rep.error_count == 0
    assert "ConsumeRemainingBytes" in cpp_rep.api_calls


def test_c_cpp_all_validator_rules() -> None:
    c_bad = _c_spec(
        harness_body='system("ls");\nconst char *s = (const char *)data;\nchar c = data[0];\n',
        extra_imports=['#include "/etc/passwd"', '#include "../../../evil.h"'],
    )
    rep = CFuzzBackend().validate_spec(c_bad)
    codes = {i.code for s in rep.steps for i in s.issues}
    assert "forbidden_construct" in codes
    assert "forbidden_include" in codes
    assert "target_not_called" in codes
    assert "null_termination_warning" in codes

    assert any(
        i.code == "entrypoint_present"
        for s in validate_c_cpp_code(_c_spec(), "int main() { return 0; }\n").steps
        for i in s.issues
    )
    cpp_bad = _cpp_spec(
        harness_body="FuzzedDataProvider fdp(data, size);\nfdp.Bogus();\ntry { codec::parse_header(data, size); } catch (...) {}\n"
    )
    cpp_codes = {i.code for s in CppFuzzBackend().validate_spec(cpp_bad).steps for i in s.issues}
    assert "invalid_fdp_method" in cpp_codes
    assert "catch_all_swallow" in cpp_codes
    assert any(
        i.code == "input_ignored"
        for s in CFuzzBackend().validate_spec(_c_spec(harness_body="decode_frame(0, 0, 0);\n")).steps
        for i in s.issues
    )
    assert any(
        i.code == "missing_size_guard"
        for s in CFuzzBackend().validate_spec(_c_spec(harness_body="decode_frame(&data[0], 1, 0);\n")).steps
        for i in s.issues
    )
