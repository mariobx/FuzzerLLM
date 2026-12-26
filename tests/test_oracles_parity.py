from types import SimpleNamespace

import pytest

from fuzzer_llm.oracles.spec_oracle_bank import (
    GeneratedOracleHarness,
    MetamorphicOracleSpec,
    normalize_oracle_kind,
    synthesize_metamorphic_harness,
    validate_oracle_harness_syntax,
)
from fuzzer_llm.oracles.stateful_fuzzer import validate_stateful_harness


class TestStatefulHarnessValidation:
    def test_validate_stateful_harness_checks_teardown_and_ast(self):
        valid_python = """
def fuzz_one(data: bytes) -> None:
    obj = object()
    try:
        _ = len(data)
    finally:
        try:
            _ = obj
        except Exception:
            pass
"""
        ok, issues = validate_stateful_harness(
            SimpleNamespace(code=valid_python, language="python", max_steps=32)
        )
        assert ok is True
        assert issues == []

        broken_syntax = "{{}} invalid python {{{"
        ok, issues = validate_stateful_harness(
            SimpleNamespace(code=broken_syntax, language="python", max_steps=32)
        )
        assert ok is False
        assert len(issues) > 0


class TestSpecOracleBankValidation:
    def test_spec_oracle_bank_round_trip_alias_and_validator(self):
        assert normalize_oracle_kind("round_trip") == "roundtrip"

        spec = MetamorphicOracleSpec(
            oracle_kind="round_trip",
            language="python",
            target_name="codec",
            primary_func="encode",
            secondary_func="decode",
        )
        harness = synthesize_metamorphic_harness(spec)
        ok, issues = validate_oracle_harness_syntax(harness)
        assert ok is True
        assert issues == []

        bad_harness = GeneratedOracleHarness(
            oracle_kind="roundtrip",
            language="python",
            code="{{}} invalid python {{{",
            filename="bad_test.py",
            invariant_description="round-trip invariant",
            build_or_run_hint="python bad_test.py",
        )
        ok, issues = validate_oracle_harness_syntax(bad_harness)
        assert ok is False
        assert len(issues) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])