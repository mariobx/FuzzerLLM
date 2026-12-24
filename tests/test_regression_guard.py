"""Direct unit tests for verification.regression_guard.audit_spec_regression."""

from __future__ import annotations

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport
from fuzzer_llm.verification.regression_guard import (
    RegressionAuditResult,
    audit_spec_regression,
)


def _spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "t1",
        "language": "python",
        "engine": "atheris",
        "target_import_or_header": "pkg.parser",
        "target_callable": "parse",
        "harness_body": "parse(data)",
        "expected_errors": ["ValueError"],
    }
    data.update(overrides)
    return HarnessSpec(**data)


def _report(**overrides: object) -> StaticAuditReport:
    data: dict[str, object] = {
        "language": "python",
        "engine": "atheris",
        "overall_status": "CLEAN",
        "calls_target": True,
        "api_calls": ["parse"],
    }
    data.update(overrides)
    return StaticAuditReport(**data)


def test_clean_pass_identical_or_improved() -> None:
    base_spec = _spec()
    cand_spec = _spec(expected_errors=["ValueError", "KeyError"])
    base_rep = _report()
    cand_rep = _report(api_calls=["parse", "validate"])

    result = audit_spec_regression(base_spec, cand_spec, base_rep, cand_rep)
    assert isinstance(result, RegressionAuditResult)
    assert result.passed is True
    assert result.violations == []


def test_language_changed_rejected() -> None:
    result = audit_spec_regression(
        _spec(language="python"),
        _spec(language="c"),
        _report(),
        _report(),
    )
    assert result.passed is False
    assert "language_changed" in result.violations


def test_target_callable_changed_rejected() -> None:
    result = audit_spec_regression(
        _spec(target_callable="parse"),
        _spec(target_callable="other_fn"),
        _report(),
        _report(),
    )
    assert result.passed is False
    assert "target_callable_changed" in result.violations


def test_target_import_or_header_changed_rejected() -> None:
    result = audit_spec_regression(
        _spec(target_import_or_header="pkg.parser"),
        _spec(target_import_or_header="pkg.other"),
        _report(),
        _report(),
    )
    assert result.passed is False
    assert "target_import_or_header_changed" in result.violations


def test_calls_target_removed_rejected() -> None:
    result = audit_spec_regression(
        _spec(),
        _spec(),
        _report(calls_target=True),
        _report(calls_target=False),
    )
    assert result.passed is False
    assert "calls_target_removed" in result.violations


def test_api_calls_empty_rejected() -> None:
    result = audit_spec_regression(
        _spec(),
        _spec(),
        _report(api_calls=["parse"]),
        _report(api_calls=[]),
    )
    assert result.passed is False
    assert "api_calls_empty" in result.violations


def test_new_fatal_expected_errors_rejected_and_sorted() -> None:
    result = audit_spec_regression(
        _spec(expected_errors=["ValueError"]),
        _spec(expected_errors=["ValueError", "SystemExit", "Exception", "KeyError"]),
        _report(),
        _report(),
    )
    assert result.passed is False
    assert "new_fatal_names:Exception,SystemExit" in result.violations


def test_preexisting_fatal_expected_error_not_flagged_as_new() -> None:
    result = audit_spec_regression(
        _spec(expected_errors=["Exception"]),
        _spec(expected_errors=["Exception"]),
        _report(),
        _report(),
    )
    assert result.passed is True
    assert result.violations == []


def test_multiple_violations_accumulated() -> None:
    result = audit_spec_regression(
        _spec(target_callable="parse", expected_errors=[]),
        _spec(target_callable="noop", expected_errors=["BaseException", "panic"]),
        _report(calls_target=True, api_calls=["parse"]),
        _report(calls_target=False, api_calls=[]),
    )
    assert result.passed is False
    assert set(result.violations) == {
        "target_callable_changed",
        "calls_target_removed",
        "api_calls_empty",
        "new_fatal_names:BaseException,panic",
    }
