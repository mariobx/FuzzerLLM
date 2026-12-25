"""Enterprise Continuous Fuzzing SLA & Release Gate evaluator.

This module provides a deterministic, pure-stdlib evaluator that checks
campaign telemetry, coverage, crash exploitability counts, and regression
counts against policy thresholds to produce a CI/CD ``PASS`` / ``WARN`` /
``BLOCK_RELEASE`` decision.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from typing import Any, Literal

__all__ = [
    "SlaVerdict",
    "FuzzSlaPolicy",
    "FuzzSlaMetrics",
    "SlaCheckItem",
    "FuzzSlaReport",
    "evaluate_fuzz_sla",
]

SlaVerdict = Literal["PASS", "WARN", "BLOCK_RELEASE"]


@dataclass(frozen=True)
class FuzzSlaPolicy:
    """Policy thresholds used to evaluate fuzzing SLAs."""

    min_total_execs: int = 10_000
    min_coverage_pct: float = 50.0
    max_open_exploitable: int = 0
    max_open_probably_exploitable: int = 0
    max_regressed_crashes: int = 0
    max_false_crash_rate_pct: float = 20.0
    min_stability_pct: float = 85.0

    def to_dict(self) -> dict[str, Any]:
        """Return the policy as a plain dictionary."""

        return {field.name: getattr(self, field.name) for field in fields(self)}


@dataclass(frozen=True)
class FuzzSlaMetrics:
    """Telemetry metrics collected from a fuzzing campaign."""

    campaign_name: str
    total_execs: int
    coverage_pct: float
    open_exploitable: int = 0
    open_probably_exploitable: int = 0
    regressed_crashes: int = 0
    false_crash_rate_pct: float = 0.0
    stability_pct: float = 100.0

    def to_dict(self) -> dict[str, Any]:
        """Return the metrics as a plain dictionary."""

        return asdict(self)


@dataclass(frozen=True)
class SlaCheckItem:
    """A single SLA check result."""

    rule_id: str
    status: Literal["PASS", "WARN", "FAIL"]
    actual: str
    threshold: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Return the check item as a plain dictionary."""

        return asdict(self)


@dataclass(frozen=True)
class FuzzSlaReport:
    """The full SLA evaluation report for a campaign."""

    campaign_name: str
    verdict: SlaVerdict
    recommended_exit_code: int
    checks: list[SlaCheckItem]
    blocking_reasons: list[str]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return the report as a plain dictionary."""

        return {
            "campaign_name": self.campaign_name,
            "verdict": self.verdict,
            "recommended_exit_code": self.recommended_exit_code,
            "checks": [check.to_dict() for check in self.checks],
            "blocking_reasons": list(self.blocking_reasons),
            "warnings": list(self.warnings),
        }

    def to_markdown(self) -> str:
        """Return a GitHub Actions ``$GITHUB_STEP_SUMMARY``-ready scorecard."""

        lines: list[str] = []
        lines.append(f"# Fuzzing SLA Scorecard: {self.campaign_name}")
        lines.append("")
        lines.append(f"**Verdict:** {self.verdict} (recommended exit code: {self.recommended_exit_code})")
        lines.append("")
        lines.append("| Rule | Status | Actual | Threshold | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for check in self.checks:
            lines.append(
                f"| {check.rule_id} | {check.status} | {check.actual} | {check.threshold} | {check.message} |"
            )
        lines.append("")
        if self.blocking_reasons:
            lines.append("## Blocking Reasons")
            lines.append("")
            for reason in self.blocking_reasons:
                lines.append(f"- {reason}")
            lines.append("")
        if self.warnings:
            lines.append("## Warnings")
            lines.append("")
            for warning in self.warnings:
                lines.append(f"- {warning}")
            lines.append("")
        return "\n".join(lines)


def _format_number(value: float) -> str:
    """Format a numeric value, dropping the trailing ``.0`` for integers."""

    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def evaluate_fuzz_sla(
    metrics: FuzzSlaMetrics, policy: FuzzSlaPolicy | None = None
) -> FuzzSlaReport:
    """Evaluate fuzzing metrics against policy thresholds.

    Args:
        metrics: The campaign telemetry to evaluate.
        policy: The policy thresholds; defaults to :class:`FuzzSlaPolicy`.

    Returns:
        A :class:`FuzzSlaReport` describing the evaluation outcome.
    """

    if policy is None:
        policy = FuzzSlaPolicy()

    checks: list[SlaCheckItem] = []
    blocking_reasons: list[str] = []
    warnings: list[str] = []

    # --- Hard blocking checks -------------------------------------------------
    if metrics.open_exploitable > policy.max_open_exploitable:
        checks.append(
            SlaCheckItem(
                rule_id="max_open_exploitable",
                status="FAIL",
                actual=_format_number(metrics.open_exploitable),
                threshold=f"<= {_format_number(policy.max_open_exploitable)}",
                message=(
                    f"Open exploitable crashes ({metrics.open_exploitable}) exceed "
                    f"policy limit ({policy.max_open_exploitable})."
                ),
            )
        )
        blocking_reasons.append(
            f"Open exploitable crashes ({metrics.open_exploitable}) exceed "
            f"policy limit ({policy.max_open_exploitable})."
        )

    if metrics.open_probably_exploitable > policy.max_open_probably_exploitable:
        checks.append(
            SlaCheckItem(
                rule_id="max_open_probably_exploitable",
                status="FAIL",
                actual=_format_number(metrics.open_probably_exploitable),
                threshold=f"<= {_format_number(policy.max_open_probably_exploitable)}",
                message=(
                    f"Open probably exploitable crashes "
                    f"({metrics.open_probably_exploitable}) exceed policy limit "
                    f"({policy.max_open_probably_exploitable})."
                ),
            )
        )
        blocking_reasons.append(
            f"Open probably exploitable crashes "
            f"({metrics.open_probably_exploitable}) exceed policy limit "
            f"({policy.max_open_probably_exploitable})."
        )

    if metrics.regressed_crashes > policy.max_regressed_crashes:
        checks.append(
            SlaCheckItem(
                rule_id="max_regressed_crashes",
                status="FAIL",
                actual=_format_number(metrics.regressed_crashes),
                threshold=f"<= {_format_number(policy.max_regressed_crashes)}",
                message=(
                    f"Regressed crashes ({metrics.regressed_crashes}) exceed "
                    f"policy limit ({policy.max_regressed_crashes})."
                ),
            )
        )
        blocking_reasons.append(
            f"Regressed crashes ({metrics.regressed_crashes}) exceed "
            f"policy limit ({policy.max_regressed_crashes})."
        )

    if metrics.total_execs < policy.min_total_execs:
        checks.append(
            SlaCheckItem(
                rule_id="min_total_execs",
                status="FAIL",
                actual=_format_number(metrics.total_execs),
                threshold=f">= {_format_number(policy.min_total_execs)}",
                message=(
                    f"Total executions ({metrics.total_execs}) below minimum "
                    f"({policy.min_total_execs})."
                ),
            )
        )
        blocking_reasons.append(
            f"Total executions ({metrics.total_execs}) below minimum "
            f"({policy.min_total_execs})."
        )

    # --- Soft warning checks --------------------------------------------------
    if metrics.coverage_pct < policy.min_coverage_pct:
        checks.append(
            SlaCheckItem(
                rule_id="min_coverage_pct",
                status="WARN",
                actual=_format_number(metrics.coverage_pct),
                threshold=f">= {_format_number(policy.min_coverage_pct)}",
                message=(
                    f"Coverage ({metrics.coverage_pct}%) below minimum "
                    f"({policy.min_coverage_pct}%)."
                ),
            )
        )
        warnings.append(
            f"Coverage ({metrics.coverage_pct}%) below minimum "
            f"({policy.min_coverage_pct}%)."
        )

    if metrics.false_crash_rate_pct > policy.max_false_crash_rate_pct:
        checks.append(
            SlaCheckItem(
                rule_id="max_false_crash_rate_pct",
                status="WARN",
                actual=_format_number(metrics.false_crash_rate_pct),
                threshold=f"<= {_format_number(policy.max_false_crash_rate_pct)}",
                message=(
                    f"False crash rate ({metrics.false_crash_rate_pct}%) exceeds "
                    f"maximum ({policy.max_false_crash_rate_pct}%)."
                ),
            )
        )
        warnings.append(
            f"False crash rate ({metrics.false_crash_rate_pct}%) exceeds "
            f"maximum ({policy.max_false_crash_rate_pct}%)."
        )

    if metrics.stability_pct < policy.min_stability_pct:
        checks.append(
            SlaCheckItem(
                rule_id="min_stability_pct",
                status="WARN",
                actual=_format_number(metrics.stability_pct),
                threshold=f">= {_format_number(policy.min_stability_pct)}",
                message=(
                    f"Stability ({metrics.stability_pct}%) below minimum "
                    f"({policy.min_stability_pct}%)."
                ),
            )
        )
        warnings.append(
            f"Stability ({metrics.stability_pct}%) below minimum "
            f"({policy.min_stability_pct}%)."
        )

    # --- Determine verdict ----------------------------------------------------
    has_blocking = any(check.status == "FAIL" for check in checks)
    if has_blocking:
        verdict: SlaVerdict = "BLOCK_RELEASE"
        exit_code = 1
    elif warnings:
        verdict = "WARN"
        exit_code = 0
    else:
        verdict = "PASS"
        exit_code = 0

    return FuzzSlaReport(
        campaign_name=metrics.campaign_name,
        verdict=verdict,
        recommended_exit_code=exit_code,
        checks=checks,
        blocking_reasons=blocking_reasons,
        warnings=warnings,
    )
