"""Tests for the anti-weakening regression guard.

Covers:
* ``audit_harness_regression`` catching every documented weakening class.
"""

from __future__ import annotations

import textwrap

from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.verification_engine.harness_regression_guard import (
    audit_harness_regression,
)

# ---------------------------------------------------------------------------
# audit_harness_regression

BASELINE_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    result = parse(payload)
    assert result is None or isinstance(result, int)
''')

NO_TARGET_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    assert payload is not None
''')

NO_FDP_BODY = textwrap.dedent('''
    result = parse(b"hardcoded-input")
    assert result is not None
''')

SWALLOWING_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    try:
        parse(payload)
    except Exception:
        pass
''')


def _baseline() -> AtherisHarnessSpec:
    return AtherisHarnessSpec(
        target_id="tgt-1",
        target_import_module="target_mod",
        target_callable="parse",
        test_one_input_body=BASELINE_BODY,
        invariants=["parse never returns a negative value"],
        expected_exceptions=["ValueError"],
    )


def _candidate(**overrides) -> AtherisHarnessSpec:
    kwargs = {
        "target_id": "tgt-1",
        "target_import_module": "target_mod",
        "target_callable": "parse",
        "test_one_input_body": BASELINE_BODY,
        "invariants": ["parse never returns a negative value"],
        "expected_exceptions": ["ValueError"],
    }
    kwargs.update(overrides)
    return AtherisHarnessSpec(**kwargs)


def test_audit_identical_candidate_passes():
    result = audit_harness_regression(_baseline(), _candidate())
    assert result.passed is True
    assert result.violations == []


def test_audit_dropped_target_call():
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=NO_TARGET_BODY))
    assert result.passed is False
    assert any("calls the target" in v for v in result.violations)


def test_audit_changed_target_callable():
    result = audit_harness_regression(_baseline(), _candidate(target_callable="other_func"))
    assert result.passed is False
    assert any("target_callable changed" in v for v in result.violations)


def test_audit_dropped_all_fdp_calls():
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=NO_FDP_BODY))
    assert result.passed is False
    assert any("dropped all fdp.* calls" in v for v in result.violations)


def test_audit_dropped_invariants():
    result = audit_harness_regression(_baseline(), _candidate(invariants=[]))
    assert result.passed is False
    assert any("dropped invariants" in v for v in result.violations)


def test_audit_forbidden_expected_exception():
    result = audit_harness_regression(_baseline(), _candidate(expected_exceptions=["Exception"]))
    assert result.passed is False
    assert any("Forbidden exception" in v for v in result.violations)


def test_audit_broadened_expected_exception():
    result = audit_harness_regression(
        _baseline(), _candidate(expected_exceptions=["ValueError", "RuntimeError"])
    )
    assert result.passed is False
    assert any("Broad exception" in v for v in result.violations)


def test_audit_new_ast_anticheat_violation():
    """A candidate introducing a swallowed-exception handler must be rejected."""
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=SWALLOWING_BODY))
    assert result.passed is False
    assert any("swallowed_exception" in v for v in result.violations)