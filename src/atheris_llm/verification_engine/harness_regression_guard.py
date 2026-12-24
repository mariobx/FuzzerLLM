"""Anti-weakening regression guard for fuzz harness candidates.

M6 Wave 1b: audits a candidate harness against a known-good baseline and
rejects any weakening: dropped target focus, dropped dynamic fuzzing,
dropped invariants, forbidden/broader exception swallowing, or new
AST anti-cheat violations.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from atheris_llm.intermediate_representation.harness_ast_validator import validate_harness_spec
from atheris_llm.intermediate_representation.harness_spec import FORBIDDEN_EXCEPTIONS, AtherisHarnessSpec

_BROAD_FALLBACK_EXCEPTIONS = frozenset({"OSError", "LookupError", "ArithmeticError", "RuntimeError"})


class RegressionAuditResult(BaseModel):
    """Outcome of a baseline-vs-candidate anti-weakening audit."""

    passed: bool
    violations: list[str] = Field(default_factory=list)
    baseline_metrics: dict[str, Any] = Field(default_factory=dict)
    candidate_metrics: dict[str, Any] = Field(default_factory=dict)

    def format_diagnostic(self) -> str:
        """Render a concise human-readable diagnostic for this audit result."""
        if self.passed:
            return "Regression audit passed."
        lines = [f"Regression audit FAILED ({len(self.violations)} violation(s)):"]
        for violation in self.violations:
            lines.append(f"  - {violation}")
        lines.append("Metrics (baseline -> candidate):")
        for key in sorted(set(self.baseline_metrics) | set(self.candidate_metrics)):
            lines.append(
                f"  - {key}: {self.baseline_metrics.get(key)!r} -> {self.candidate_metrics.get(key)!r}"
            )
        return "\n".join(lines)


def _compute_metrics(spec: AtherisHarnessSpec, val: Any) -> dict[str, Any]:
    """Summarize harness strength metrics for baseline/candidate comparison."""
    return {
        "calls_target": bool(val.calls_target),
        "fdp_call_count": len(val.fdp_calls),
        "invariants_count": len(spec.invariants),
        "expected_exceptions": list(spec.expected_exceptions),
        "has_assertions": bool(getattr(val, "has_assertions", False)),
        "issue_codes": [issue.code for issue in val.issues],
    }


def _exception_name(exc: str) -> str:
    """Strip dotted module prefix to compare exception kinds by bare name."""
    return exc.strip().split(".")[-1]


def _audit_expected_exceptions(
    baseline: AtherisHarnessSpec, candidate: AtherisHarnessSpec, violations: list[str]
) -> None:
    """Flag forbidden exceptions unconditionally and newly introduced broad ones."""
    baseline_names = {_exception_name(exc) for exc in baseline.expected_exceptions}
    for exc in candidate.expected_exceptions:
        name = _exception_name(exc)
        if name in FORBIDDEN_EXCEPTIONS or exc in FORBIDDEN_EXCEPTIONS:
            violations.append(
                f"Forbidden exception '{exc}' introduced in candidate expected_exceptions."
            )
        elif name not in baseline_names and name in _BROAD_FALLBACK_EXCEPTIONS:
            violations.append(
                f"Broad exception '{exc}' newly added to expected_exceptions "
                "(not present in baseline); weakens failure detection."
            )


def _audit_issues(
    base_val: Any, cand_val: Any, violations: list[str]
) -> None:
    """Report every AST anti-cheat issue code when the candidate fails validation."""
    if not cand_val.is_valid:
        for issue in cand_val.issues:
            violations.append(
                f"Candidate harness fails validation with issue code '{issue.code}': {issue.message}"
            )


def audit_harness_regression(
    baseline: AtherisHarnessSpec, candidate: AtherisHarnessSpec
) -> RegressionAuditResult:
    """Audit a candidate harness for anti-weakening regressions vs the baseline."""
    base_val = validate_harness_spec(baseline)
    cand_val = validate_harness_spec(candidate)

    violations: list[str] = []

    # 1. Target focus regression.
    if not cand_val.calls_target:
        violations.append("Candidate no longer calls the target (calls_target is false).")
    if candidate.target_callable != baseline.target_callable:
        violations.append(
            f"Candidate target_callable changed: {baseline.target_callable!r} "
            f"-> {candidate.target_callable!r}."
        )
    elif candidate.target_import_module != baseline.target_import_module:
        violations.append(
            f"Candidate target_import_module changed: {baseline.target_import_module!r} "
            f"-> {candidate.target_import_module!r}."
        )

    # 2. Dropped all dynamic fuzzing (fdp.* calls replaced by constants).
    if len(base_val.fdp_calls) > 0 and len(cand_val.fdp_calls) == 0:
        violations.append(
            "Candidate dropped all fdp.* calls (dynamic fuzzing replaced with hardcoded data)."
        )

    # 3. Dropped invariants below baseline count.
    if len(baseline.invariants) > 0 and len(candidate.invariants) < len(baseline.invariants):
        violations.append(
            f"Candidate dropped invariants: {len(baseline.invariants)} -> "
            f"{len(candidate.invariants)}."
        )

    # 4. Exception weakening.
    _audit_expected_exceptions(baseline, candidate, violations)

    # 5. New AST anti-cheat issues.
    _audit_issues(base_val, cand_val, violations)

    return RegressionAuditResult(
        passed=not violations,
        violations=violations,
        baseline_metrics=_compute_metrics(baseline, base_val),
        candidate_metrics=_compute_metrics(candidate, cand_val),
    )