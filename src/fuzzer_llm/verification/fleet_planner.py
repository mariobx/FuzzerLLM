"""M291 Arena Multi-Host Fleet Orchestrator & Ensemble Load-Balancer Planner."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "HostSpec",
    "TargetWeight",
    "LaneAssignment",
    "FleetDeploymentPlan",
    "plan_fleet_deployment",
    "write_fleet_plan",
]

# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class HostSpec:
    """A single fuzzing host in the fleet."""

    host_id: str
    cpu_cores: int
    ram_gb: float
    has_bwrap: bool = True
    has_clang: bool = True
    has_cargo: bool = False
    has_go: bool = False
    has_python: bool = True
    address: str = "127.0.0.1"


@dataclass
class TargetWeight:
    """A fuzzing target with ROI weighting and sanitizer preferences."""

    target_id: str
    language: str
    binary_path: str
    roi_score: float
    sanitizers: list[str] = field(default_factory=lambda: ["asan", "ubsan"])


@dataclass
class LaneAssignment:
    """A single fuzzing lane (host + target + sanitizer + engine)."""

    lane_id: str
    host_id: str
    target_id: str
    language: str
    sanitizer: str
    engine: str
    cpu_threads: int
    mem_limit_mb: int
    corpus_dir: str
    estimated_execs_per_sec: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "lane_id": self.lane_id,
            "host_id": self.host_id,
            "target_id": self.target_id,
            "language": self.language,
            "sanitizer": self.sanitizer,
            "engine": self.engine,
            "cpu_threads": self.cpu_threads,
            "mem_limit_mb": self.mem_limit_mb,
            "corpus_dir": self.corpus_dir,
            "estimated_execs_per_sec": self.estimated_execs_per_sec,
        }


@dataclass
class FleetDeploymentPlan:
    """The complete fleet deployment plan."""

    campaign_name: str
    hosts_used: int
    total_cores_allocated: int
    total_ram_mb_allocated: int
    estimated_aggregate_execs_per_sec: int
    assignments: list[LaneAssignment]
    warnings: list[str]
    arena_manifest: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_name": self.campaign_name,
            "hosts_used": self.hosts_used,
            "total_cores_allocated": self.total_cores_allocated,
            "total_ram_mb_allocated": self.total_ram_mb_allocated,
            "estimated_aggregate_execs_per_sec": self.estimated_aggregate_execs_per_sec,
            "assignments": [a.to_dict() for a in self.assignments],
            "warnings": self.warnings,
            "arena_manifest": self.arena_manifest,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# Fleet Deployment Plan: {self.campaign_name}")
        lines.append("")
        lines.append(f"- **Hosts used:** {self.hosts_used}")
        lines.append(f"- **Total cores allocated:** {self.total_cores_allocated}")
        lines.append(f"- **Total RAM allocated:** {self.total_ram_mb_allocated} MB")
        lines.append(f"- **Estimated aggregate execs/sec:** {self.estimated_aggregate_execs_per_sec}")
        lines.append("")
        if self.warnings:
            lines.append("## Warnings")
            lines.append("")
            for w in self.warnings:
                lines.append(f"- {w}")
            lines.append("")
        lines.append("## Lane Assignments")
        lines.append("")
        lines.append("| Lane | Host | Target | Lang | Sanitizer | Engine | Threads | Mem (MB) | Corpus | Est. EPS |")
        lines.append("|------|------|--------|------|-----------|--------|---------|----------|--------|----------|")
        for a in self.assignments:
            lines.append(
                f"| {a.lane_id} | {a.host_id} | {a.target_id} | {a.language} "
                f"| {a.sanitizer} | {a.engine} | {a.cpu_threads} | {a.mem_limit_mb} "
                f"| {a.corpus_dir} | {a.estimated_execs_per_sec} |"
            )
        lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_LANGUAGE_CAPABILITY: dict[str, str] = {
    "c": "has_clang",
    "cpp": "has_clang",
    "rust": "has_cargo",
    "go": "has_go",
    "python": "has_python",
}

_ENGINE_BY_LANG: dict[str, str] = {
    "c": "afl++",
    "cpp": "afl++",
    "rust": "cargo-fuzz",
    "go": "go-fuzz",
    "python": "atheris",
}

_EPS_PER_CORE: dict[str, dict[str, int]] = {
    "c": {"asan": 12000, "ubsan": 15000, "cov": 18000},
    "cpp": {"asan": 12000, "ubsan": 15000, "cov": 18000},
    "rust": {"asan": 10000, "ubsan": 10000, "cov": 12000},
    "go": {"asan": 6000, "ubsan": 6000, "cov": 8000},
    "python": {"asan": 1500, "ubsan": 1500, "cov": 2000},
}

_DEFAULT_EPS = 5000


def _host_supports(host: HostSpec, language: str) -> bool:
    cap = _LANGUAGE_CAPABILITY.get(language)
    if cap is None:
        return False
    return bool(getattr(host, cap, False))


def _eps_for(language: str, sanitizer: str, cores: int) -> int:
    lang_eps = _EPS_PER_CORE.get(language, {})
    per_core = lang_eps.get(sanitizer, _DEFAULT_EPS)
    return per_core * cores


def _mem_limit(host: HostSpec, max_mem_per_worker_mb: int) -> int:
    host_cap = int(host.ram_gb * 1024 * 0.8)
    return min(host_cap, max_mem_per_worker_mb)


# ---------------------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------------------


def plan_fleet_deployment(
    campaign_name: str,
    hosts: list[HostSpec],
    targets: list[TargetWeight],
    *,
    reserve_cores_per_host: int = 1,
    max_mem_per_worker_mb: int = 2048,
) -> FleetDeploymentPlan:
    """Compute an optimal multi-host, multi-sanitizer fuzzing ensemble plan."""
    if not hosts:
        raise ValueError("hosts list must not be empty")
    if not targets:
        raise ValueError("targets list must not be empty")

    warnings: list[str] = []
    usable_hosts: list[HostSpec] = []

    for h in hosts:
        if not h.has_bwrap:
            warnings.append(f"Host '{h.host_id}' lacks bwrap sandbox; skipped.")
            continue
        usable_hosts.append(h)

    if not usable_hosts:
        warnings.append("No usable hosts after bwrap filter; plan is empty.")

    # Determine which targets can run on which hosts
    target_host_map: dict[str, list[HostSpec]] = {}
    for t in targets:
        compatible = [h for h in usable_hosts if _host_supports(h, t.language)]
        if not compatible:
            warnings.append(
                f"Target '{t.target_id}' (lang={t.language}) has no compatible host."
            )
        target_host_map[t.target_id] = compatible

    # Compute total ROI for proportional allocation
    total_roi = sum(t.roi_score for t in targets)
    if total_roi <= 0:
        total_roi = 1.0

    # Available cores per host
    host_available_cores: dict[str, int] = {}
    for h in usable_hosts:
        avail = max(h.cpu_cores - reserve_cores_per_host, 0)
        host_available_cores[h.host_id] = avail

    total_available_cores = sum(host_available_cores.values())
    if total_available_cores <= 0:
        warnings.append("No available cores after reservation; plan is empty.")

    assignments: list[LaneAssignment] = []
    lane_counter = 0

    for t in targets:
        compatible_hosts = target_host_map.get(t.target_id, [])
        if not compatible_hosts:
            continue

        # Proportional share of total cores for this target
        target_share = t.roi_score / total_roi
        target_cores = int(total_available_cores * target_share)
        if target_cores < 1:
            target_cores = 1

        # Distribute target_cores across its sanitizers
        n_sans = len(t.sanitizers)
        if n_sans == 0:
            n_sans = 1
            t.sanitizers = ["asan"]

        cores_per_san = max(target_cores // n_sans, 1)
        remainder = target_cores - cores_per_san * n_sans

        for i, san in enumerate(t.sanitizers):
            cores = cores_per_san + (1 if i < remainder else 0)
            if cores < 1:
                cores = 1

            # Pick the host with the most available cores that supports this target
            best_host: HostSpec | None = None
            best_cores = -1
            for h in compatible_hosts:
                avail = host_available_cores.get(h.host_id, 0)
                if avail > best_cores:
                    best_cores = avail
                    best_host = h

            if best_host is None or best_cores < 1:
                warnings.append(
                    f"Insufficient cores for target '{t.target_id}' sanitizer '{san}'."
                )
                continue

            # Cap cores to what the host actually has available
            actual_cores = min(cores, best_cores)
            if actual_cores < 1:
                actual_cores = 1

            mem = _mem_limit(best_host, max_mem_per_worker_mb)
            eps = _eps_for(t.language, san, actual_cores)
            engine = _ENGINE_BY_LANG.get(t.language, "afl++")
            corpus_dir = f"/corpus/{t.target_id}/{san}"

            lane_counter += 1
            lane_id = f"lane-{lane_counter:03d}"

            assignments.append(
                LaneAssignment(
                    lane_id=lane_id,
                    host_id=best_host.host_id,
                    target_id=t.target_id,
                    language=t.language,
                    sanitizer=san,
                    engine=engine,
                    cpu_threads=actual_cores,
                    mem_limit_mb=mem,
                    corpus_dir=corpus_dir,
                    estimated_execs_per_sec=eps,
                )
            )

            # Decrement host available cores
            host_available_cores[best_host.host_id] -= actual_cores

    hosts_used = len({a.host_id for a in assignments})
    total_cores_allocated = sum(a.cpu_threads for a in assignments)
    total_ram_mb_allocated = sum(a.mem_limit_mb for a in assignments)
    aggregate_eps = sum(a.estimated_execs_per_sec for a in assignments)

    arena_manifest: dict[str, Any] = {
        "schema_version": 1,
        "campaign_name": campaign_name,
        "hosts_used": hosts_used,
        "total_cores_allocated": total_cores_allocated,
        "total_ram_mb_allocated": total_ram_mb_allocated,
        "estimated_aggregate_execs_per_sec": aggregate_eps,
        "assignments": [a.to_dict() for a in assignments],
        "warnings": warnings,
    }

    return FleetDeploymentPlan(
        campaign_name=campaign_name,
        hosts_used=hosts_used,
        total_cores_allocated=total_cores_allocated,
        total_ram_mb_allocated=total_ram_mb_allocated,
        estimated_aggregate_execs_per_sec=aggregate_eps,
        assignments=assignments,
        warnings=warnings,
        arena_manifest=arena_manifest,
    )


def write_fleet_plan(plan: FleetDeploymentPlan, out_dir: Path) -> tuple[Path, Path]:
    """Write fleet_plan.json and fleet_plan.md inside out_dir, verifying containment."""
    resolved = out_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)

    json_path = resolved / "fleet_plan.json"
    md_path = resolved / "fleet_plan.md"

    # Safety: ensure paths are strictly inside out_dir
    if not json_path.is_relative_to(resolved):
        raise ValueError(f"json path {json_path} escapes out_dir {resolved}")
    if not md_path.is_relative_to(resolved):
        raise ValueError(f"md path {md_path} escapes out_dir {resolved}")

    json_path.write_text(json.dumps(plan.to_dict(), indent=2) + "\n", encoding="utf-8")
    md_path.write_text(plan.to_markdown(), encoding="utf-8")

    return json_path, md_path
