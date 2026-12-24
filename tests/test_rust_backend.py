"""Tests for M17 Rust static-only backend (cargo-fuzz & LibAFL, 9 rules, zero cargo exec)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends.rust import RUST_ALLOWED_API, RustFuzzBackend
from fuzzer_llm.backends.rust.validator import validate_rust_code
from fuzzer_llm.ir import HarnessSpec
from fuzzer_llm.verification import verify_spec_statically


def _rs_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "rust:tlv.rs:decode_tlv:1",
        "language": "rust",
        "engine": "cargo-fuzz",
        "target_import_or_header": "my_crate::tlv::decode_tlv",
        "target_callable": "decode_tlv",
        "harness_body": "let _ = decode_tlv(data);\n",
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def test_rust_cargo_fuzz_and_libafl_emission(tmp_path: Path) -> None:
    backend = RustFuzzBackend()
    assert "fuzz_target" in RUST_ALLOWED_API

    em1, rep1 = verify_spec_statically(backend, _rs_spec(), None, [], tmp_path)
    em2, _ = verify_spec_statically(backend, _rs_spec(), None, [], tmp_path)
    assert [e.content for e in em1] == [e.content for e in em2]
    assert rep1.overall_status == "CLEAN"
    assert any(s.name == "rust_cargo_toml_parse" and s.status == "passed" for s in rep1.steps)
    assert any(s.name == "rust_build_rs_safety_note" and s.status == "skipped_tool_missing" for s in rep1.steps)

    em_la, rep_la = verify_spec_statically(backend, _rs_spec(engine="libafl"), None, [], tmp_path)
    assert rep_la.overall_status == "CLEAN"
    assert any(e.rel_path == "fuzz/src/main.rs" for e in em_la)


def test_rust_validator_catches_all_rules() -> None:
    backend = RustFuzzBackend()
    bad = _rs_spec(
        harness_body=(
            'let _ = std::process::Command::new("ls");\n'
            "let _ = std::panic::catch_unwind(|| { let _ = decode_tlv(data); });\n"
            "unsafe { let _ = data.len(); }\n"
            "let _ = data.first().unwrap();\n"
        )
    )
    codes = {i.code for s in backend.validate_spec(bad).steps for i in s.issues}
    assert "forbidden_construct" in codes
    assert "swallowed_panic" in codes
    assert "unsafe_in_harness" in codes
    assert "forbidden_expect_in_target_setup" in codes

    assert any(
        i.code == "unsafe_in_harness" and i.severity == "warning"
        for s in validate_rust_code(_rs_spec(), '#![no_main]\nuse libfuzzer_sys::fuzz_target;\nfuzz_target!(|data: &[u8]| { unsafe { let _ = decode_tlv(data); } });', symbol_has_unsafe=True).steps
        for i in s.issues
    )
    assert any(
        i.code == "no_main_fn"
        for s in validate_rust_code(_rs_spec(), "fuzz_target!(|data: &[u8]| { let _ = decode_tlv(data); });").steps
        for i in s.issues
    )
    assert any(
        i.code == "input_ignored"
        for s in backend.validate_spec(_rs_spec(harness_body="let _ = decode_tlv(&[]);")).steps
        for i in s.issues
    )
    assert any(
        i.code == "target_not_called"
        for s in backend.validate_spec(_rs_spec(harness_body="let _ = data.len();")).steps
        for i in s.issues
    )
