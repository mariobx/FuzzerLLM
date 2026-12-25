from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from fuzzer_llm.verification.sanitizer_matrix import (
    get_sanitizer_profile,
    validate_sanitizer_combination,
)

# Constants for estimation logic
BASE_EXECS_PER_SEC: Final[dict[str, int]] = {
    "c": 2500,
    "cpp": 2500,
    "rust": 2000,
    "go": 1200,
    "python": 450,
    "js": 600,
}
DEFAULT_BASE_EXECS: Final[int] = 800
RAM_WARNING_THRESHOLD_GB: Final[float] = 64.0


@dataclass(frozen=True)
class TargetBudgetLine:
    """Represents the estimated resource consumption for a single fuzzing target."""

    target_name: str
    language: str
    sanitizers: list[str]
    workers: int
    duration_hours: float
    cpu_hours: float
    peak_ram_gb: float
    estimated_total_execs: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "language": self.language,
            "sanitizers": self.sanitizers,
            "workers": self.workers,
            "duration_hours": self.duration_hours,
            "cpu_hours": self.cpu_hours,
            "peak_ram_gb": self.peak_ram_gb,
            "estimated_total_execs": self.estimated_total_execs,
        }


@dataclass(frozen=True)
class CampaignBudgetReport:
    """Aggregated budget report for a multi-target fuzzing campaign."""

    campaign_name: str
    target_count: int
    total_workers: int
    total_cpu_hours: float
    total_peak_ram_gb: float
    total_estimated_execs: int
    estimated_local_energy_usd: float
    estimated_cloud_ondemand_usd: float
    estimated_cloud_spot_usd: float
    lines: list[TargetBudgetLine]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_name": self.campaign_name,
            "target_count": self.target_count,
            "total_workers": self.total_workers,
            "total_cpu_hours": self.total_cpu_hours,
            "total_peak_ram_gb": self.total_peak_ram_gb,
            "total_estimated_execs": self.total_estimated_execs,
            "estimated_local_energy_usd": self.estimated_local_energy_usd,
            "estimated_cloud_ondemand_usd": self.estimated_cloud_ondemand_usd,
            "estimated_cloud_spot_usd": self.estimated_cloud_spot_usd,
            "lines": [line.to_dict() for line in self.lines],
            "warnings": self.warnings,
        }

    def to_markdown(self) -> str:
        """Generates a clean Markdown table for resource and cost breakdown."""
        header = (
            f"# Campaign Budget Report: {self.campaign_name}\n\n"
            "| Target | Lang | Workers | CPU Hrs | RAM (GB) | Execs |\n"
            "| :--- | :--- | :---: | :---: | :---: | :---: |\n"
        )
        rows = []
        for line in self.lines:
            rows.append(
                f"| {line.target_name} | {line.language} | {line.workers} | "
                f"{line.cpu_hours:.1f} | {line.peak_ram_gb:.1f} | {line.estimated_total_execs:,} |"
            )

        summary = (
            f"\n## Summary\n"
            f"- **Total Targets:** {self.target_count}\n"
            f"- **Total Workers:** {self.total_workers}\n"
            f"- **Total CPU Hours:** {self.total_cpu_hours:.2f}\n"
            f"- **Total Peak RAM:** {self.total_peak_ram_gb:.2f} GB\n"
            f"- **Total Executions:** {self.total_estimated_execs:,}\n\n"
            f"## Estimated Costs\n"
            f"| Type | Estimated Cost |\n"
            f"| :--- | :--- |\n"
            f"| Local Energy | ${self.estimated_local_energy_usd:.2f} |\n"
            f"| Cloud On-Demand | ${self.estimated_cloud_ondemand_usd:.2f} |\n"
            f"| Cloud Spot | ${self.estimated_cloud_spot_usd:.2f} |\n"
        )

        warnings_str = ""
        if self.warnings:
            warnings_str = "\n## Warnings\n" + "\n".join(f"- {w}" for w in self.warnings) + "\n"

        return header + "\n".join(rows) + summary + warnings_str


def estimate_campaign_budget(
    campaign_name: str,
    targets: list[dict[str, Any]],
    *,
    default_duration_hours: float = 24.0,
    cloud_vcpu_hour_usd: float = 0.048,
    spot_discount: float = 0.35,
    local_kwh_usd: float = 0.14,
) -> CampaignBudgetReport:
    """
    Calculates the estimated compute, memory, and financial cost for a fuzzing campaign.
    """
    lines: list[TargetBudgetLine] = []
    warnings: list[str] = []

    total_cpu_hours = 0.0
    total_peak_ram_gb = 0.0
    total_workers = 0
    total_execs = 0

    for t_cfg in targets:
        name = t_cfg.get("target_name", "unknown")
        lang = t_cfg.get("language", "c").lower()
        sanitizers = t_cfg.get("sanitizers", ["none"])
        workers = t_cfg.get("workers", 1)
        duration = t_cfg.get("duration_hours", default_duration_hours)

        # 1. Validate Sanitizers & Get Overhead
        compat = validate_sanitizer_combination(sanitizers, language=lang)
        if not compat.compatible:
            warnings.append(f"Target '{name}' has conflicting sanitizers: {compat.conflicts}")

        cpu_overhead_total = 1.0
        ram_overhead_total = 1.0

        for s_name in sanitizers:
            try:
                prof = get_sanitizer_profile(s_name, language=lang)
                if s_name != "none":
                    cpu_overhead_total *= prof.estimated_cpu_overhead_x
                    ram_overhead_total *= prof.estimated_ram_overhead_x
            except Exception:
                pass

        # 2. Compute Resources
        base_ram_gb = 8.0
        target_peak_ram = base_ram_gb * ram_overhead_total
        target_cpu_hours = float(workers) * duration

        # 3. Compute Executions
        base_rate = BASE_EXECS_PER_SEC.get(lang, DEFAULT_BASE_EXECS)
        effective_rate = base_rate / cpu_overhead_total
        total_seconds = duration * 3600
        target_execs = int(effective_rate * workers * total_seconds)

        lines.append(
            TargetBudgetLine(
                target_name=name,
                language=lang,
                sanitizers=sanitizers,
                workers=workers,
                duration_hours=duration,
                cpu_hours=target_cpu_hours,
                peak_ram_gb=target_peak_ram,
                estimated_total_execs=target_execs,
            )
        )

        total_cpu_hours += target_cpu_hours
        total_peak_ram_gb += target_peak_ram
        total_workers += workers
        total_execs += target_execs

    if total_peak_ram_gb > RAM_WARNING_THRESHOLD_GB:
        warnings.append(
            f"Total peak RAM ({total_peak_ram_gb:.1f} GB) exceeds workstation threshold "
            f"({RAM_WARNING_THRESHOLD_GB} GB)."
        )

    # 4. Financial Estimates
    avg_workstation_kw = 0.5
    estimated_local_energy_usd = total_cpu_hours * avg_workstation_kw * local_kwh_usd

    estimated_cloud_ondemand_usd = total_cpu_hours * cloud_vcpu_hour_usd
    estimated_cloud_spot_usd = estimated_cloud_ondemand_usd * (1.0 - spot_discount)

    return CampaignBudgetReport(
        campaign_name=campaign_name,
        target_count=len(targets),
        total_workers=total_workers,
        total_cpu_hours=total_cpu_hours,
        total_peak_ram_gb=total_peak_ram_gb,
        total_estimated_execs=total_execs,
        estimated_local_energy_usd=estimated_local_energy_usd,
        estimated_cloud_ondemand_usd=estimated_cloud_ondemand_usd,
        estimated_cloud_spot_usd=estimated_cloud_spot_usd,
        lines=lines,
        warnings=warnings,
    )


__all__ = [
    "TargetBudgetLine",
    "CampaignBudgetReport",
    "estimate_campaign_budget",
]
