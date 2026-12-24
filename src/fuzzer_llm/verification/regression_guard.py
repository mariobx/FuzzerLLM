"""Regression audit for spec-level changes between baseline and candidate runs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport

_FATAL_NAMES = {
    "Exception",
    "BaseException",
    "AssertionError",
    "MemoryError",
    "RecursionError",
    "SystemExit",
    "KeyboardInterrupt",
    "panic",
    "Error",
    "std::exception",
}


class RegressionAuditResult(BaseModel):
    passed: bool
    violations: list[str] = Field(default_factory=list)


def audit_spec_regression(
    baseline_spec: HarnessSpec,
    candidate_spec: HarnessSpec,
    baseline_report: StaticAuditReport,
    candidate_report: StaticAuditReport,
) -> RegressionAuditResult:
    """Compare baseline and candidate specs, collecting regression violations."""
    violations: list[str] = []

    if candidate_spec.language != baseline_spec.language:
        violations.append("language_changed")
    if candidate_spec.target_callable != baseline_spec.target_callable:
        violations.append("target_callable_changed")
    if candidate_spec.target_import_or_header != baseline_spec.target_import_or_header:
        violations.append("target_import_or_header_changed")
    if baseline_report.calls_target and not candidate_report.calls_target:
        violations.append("calls_target_removed")
    if (
        len(baseline_report.api_calls) > 0
        and len(candidate_report.api_calls) == 0
    ):
        violations.append("api_calls_empty")

    baseline_names = set(baseline_spec.expected_errors)
    candidate_names = set(candidate_spec.expected_errors)
    new_fatal_names = sorted(
        name for name in candidate_names if name in _FATAL_NAMES and name not in baseline_names
    )
    if new_fatal_names:
        violations.append("new_fatal_names:" + ",".join(new_fatal_names))

    return RegressionAuditResult(
        passed=len(violations) == 0,
        violations=violations,
    )
