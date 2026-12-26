"""Unified closed-loop SOTA fuzzing campaign controller.

Composes bandit core allocation and coverage-velocity analysis into
concrete per-round control actions for multi-target continuous fuzzing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
)
from fuzzer_llm.verification.coverage_velocity import (
    CoverageSample,
    analyze_coverage_velocity,
)

__all__ = [
    "ControlActionKind",
    "TargetCampaignInput",
    "ControlAction",
    "CampaignControlPlan",
    "compute_campaign_control_plan",
]

ControlActionKind = Literal[
    "ALLOCATE_CORES",
    "TRIGGER_G2FUZZ_BOOST",
    "SYNC_CORPUS",
    "MINIMIZE_CORPUS",
    "SYNTH_REGRESSION",
    "STOP_SATURATED",
    "HOLD",
]

# Fields the bandit telemetry state may or may not accept (resilient during
# parallel wave builds where TargetTelemetryState is being extended).
_TELEMETRY_FIELDS: frozenset[str] = frozenset(
    getattr(TargetTelemetryState, "__dataclass_fields__", {})
)


@dataclass(frozen=True)
class TargetCampaignInput:
    """Per-target telemetry snapshot for one campaign round."""

    target_id: str
    current_cores: int
    execs_total: int
    execs_per_sec: float
    cov_edges: int
    recent_edge_gain: int
    plateau_secs: float
    crashes_found: int
    corpus_size: int
    corpus_duplicate_ratio: float = 0.0
    samples: list[CoverageSample] = field(default_factory=list)
    static_roi_score: float = 1.0
    pulls: int = 1
    distance_progress: float = 0.0
    fishfuzz_score: float = 0.0


@dataclass(frozen=True)
class ControlAction:
    """A single concrete control action for a target."""

    target_id: str
    action: ControlActionKind
    priority: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    params: dict[str, Any]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "action": self.action,
            "priority": self.priority,
            "params": dict(self.params),
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class CampaignControlPlan:
    """Full per-round control plan across all targets."""

    round_number: int
    total_cores: int
    core_allocations: dict[str, int]
    actions: list[ControlAction]
    saturated_targets: list[str]
    boost_candidates: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_number": self.round_number,
            "total_cores": self.total_cores,
            "core_allocations": dict(self.core_allocations),
            "actions": [a.to_dict() for a in self.actions],
            "saturated_targets": list(self.saturated_targets),
            "boost_candidates": list(self.boost_candidates),
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# Campaign Control Plan — Round {self.round_number}")
        lines.append("")
        lines.append(f"- **Total cores:** {self.total_cores}")
        lines.append(f"- **Saturated targets:** {', '.join(self.saturated_targets) or '—'}")
        lines.append(f"- **Boost candidates:** {', '.join(self.boost_candidates) or '—'}")
        lines.append("")
        lines.append("## Core Allocations")
        lines.append("")
        if self.core_allocations:
            lines.append("| Target | Cores |")
            lines.append("|--------|-------|")
            for tid, cores in self.core_allocations.items():
                lines.append(f"| {tid} | {cores} |")
        else:
            lines.append("_No targets._")
        lines.append("")
        lines.append("## Actions")
        lines.append("")
        if self.actions:
            lines.append("| Target | Action | Priority | Rationale |")
            lines.append("|--------|--------|----------|-----------|")
            for a in self.actions:
                lines.append(f"| {a.target_id} | {a.action} | {a.priority} | {a.rationale} |")
        else:
            lines.append("_No actions._")
        lines.append("")
        return "\n".join(lines)


def _build_telemetry_state(t: TargetCampaignInput) -> TargetTelemetryState:
    """Build a TargetTelemetryState, forwarding new optional fields only if accepted."""
    extra: dict[str, Any] = {}
    if "distance_progress" in _TELEMETRY_FIELDS:
        extra["distance_progress"] = t.distance_progress
    if "fishfuzz_score" in _TELEMETRY_FIELDS:
        extra["fishfuzz_score"] = t.fishfuzz_score
    return TargetTelemetryState(
        target_id=t.target_id,
        current_cores=t.current_cores,
        execs_total=t.execs_total,
        execs_per_sec=t.execs_per_sec,
        cov_edges=t.cov_edges,
        recent_edge_gain=t.recent_edge_gain,
        plateau_secs=t.plateau_secs,
        crashes_found=t.crashes_found,
        static_roi_score=t.static_roi_score,
        pulls=t.pulls,
        **extra,
    )


def compute_campaign_control_plan(
    targets: list[TargetCampaignInput],
    *,
    total_cores: int,
    round_number: int = 1,
    plateau_boost_secs: float = 120.0,
    duplicate_minimize_threshold: float = 0.25,
) -> CampaignControlPlan:
    """Compute the closed-loop control plan for one campaign round.

    Composes bandit core allocation and coverage-velocity analysis into
    concrete per-round control actions.
    """
    if not targets:
        return CampaignControlPlan(
            round_number=round_number,
            total_cores=total_cores,
            core_allocations={},
            actions=[],
            saturated_targets=[],
            boost_candidates=[],
        )

    # --- Build telemetry states for bandit scheduler ---
    telemetry_states: list[TargetTelemetryState] = [
        _build_telemetry_state(t) for t in targets
    ]

    # --- Bandit core allocation ---
    bandit_report = allocate_bandit_cores(telemetry_states, total_cores)
    core_allocations: dict[str, int] = {
        d.target_id: d.recommended_cores for d in bandit_report.decisions
    }

    # --- Coverage velocity analysis ---
    velocity_reports: dict[str, Any] = {}
    for t in targets:
        if len(t.samples) >= 3:
            velocity_reports[t.target_id] = analyze_coverage_velocity(t.samples)

    # --- Build actions ---
    actions: list[ControlAction] = []
    saturated_targets: list[str] = []
    boost_candidates: list[str] = []

    for t in targets:
        # ALLOCATE_CORES when recommended != current
        recommended = core_allocations.get(t.target_id, t.current_cores)
        if recommended != t.current_cores:
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="ALLOCATE_CORES",
                    priority="MEDIUM",
                    params={"from_cores": t.current_cores, "to_cores": recommended},
                    rationale=(
                        f"Bandit UCB1 recommends {recommended} cores "
                        f"(currently {t.current_cores}) based on reward signal."
                    ),
                )
            )

        # TRIGGER_G2FUZZ_BOOST when plateau or velocity BOOST_SEEDS
        velocity = velocity_reports.get(t.target_id)
        velocity_boost = velocity is not None and velocity.recommendation == "BOOST_SEEDS"
        if t.plateau_secs >= plateau_boost_secs or velocity_boost:
            boost_candidates.append(t.target_id)
            reason_parts: list[str] = []
            if t.plateau_secs >= plateau_boost_secs:
                reason_parts.append(
                    f"plateau of {t.plateau_secs:.0f}s exceeds threshold {plateau_boost_secs:.0f}s"
                )
            if velocity_boost:
                reason_parts.append("coverage velocity recommends BOOST_SEEDS")
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="TRIGGER_G2FUZZ_BOOST",
                    priority="HIGH",
                    params={"plateau_secs": t.plateau_secs, "velocity_boost": velocity_boost},
                    rationale="; ".join(reason_parts),
                )
            )

        # MINIMIZE_CORPUS when duplicate ratio high and corpus large enough
        if t.corpus_duplicate_ratio >= duplicate_minimize_threshold and t.corpus_size >= 10:
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="MINIMIZE_CORPUS",
                    priority="MEDIUM",
                    params={
                        "corpus_size": t.corpus_size,
                        "duplicate_ratio": t.corpus_duplicate_ratio,
                    },
                    rationale=(
                        f"Corpus duplicate ratio {t.corpus_duplicate_ratio:.2f} "
                        f"exceeds threshold {duplicate_minimize_threshold:.2f} "
                        f"with {t.corpus_size} entries."
                    ),
                )
            )

        # SYNTH_REGRESSION when crashes found
        if t.crashes_found > 0:
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="SYNTH_REGRESSION",
                    priority="CRITICAL",
                    params={"crashes_found": t.crashes_found},
                    rationale=(
                        f"{t.crashes_found} crash(es) detected; "
                        "synthesize regression test(s) to lock in fix."
                    ),
                )
            )

        # STOP_SATURATED when velocity says so
        if velocity is not None and velocity.recommendation == "STOP_SATURATED":
            saturated_targets.append(t.target_id)
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="STOP_SATURATED",
                    priority="LOW",
                    params={
                        "peak_edges": velocity.peak_edges,
                        "projected_edges_2x_time": velocity.projected_edges_2x_time,
                    },
                    rationale=(
                        f"Coverage velocity analysis indicates saturation "
                        f"(peak {velocity.peak_edges} edges, "
                        f"projected 2x-time {velocity.projected_edges_2x_time})."
                    ),
                )
            )

    # --- Boost candidate prioritization: higher fishfuzz_score first (stable tie-break) ---
    fishfuzz_by_id: dict[str, float] = {t.target_id: t.fishfuzz_score for t in targets}
    boost_candidates.sort(key=lambda tid: -fishfuzz_by_id.get(tid, 0.0))

    # --- SYNC_CORPUS across peers ---
    if len(targets) >= 2:
        has_gain = any(t.recent_edge_gain > 0 for t in targets)
        has_plateau = any(t.plateau_secs >= plateau_boost_secs for t in targets)
        if has_gain and has_plateau:
            for t in targets:
                if t.plateau_secs >= plateau_boost_secs:
                    actions.append(
                        ControlAction(
                            target_id=t.target_id,
                            action="SYNC_CORPUS",
                            priority="MEDIUM",
                            params={"source": "peer_with_gain"},
                            rationale=(
                                "Peer target has recent edge gain while this target "
                                "is plateauing; sync corpus to transfer useful inputs."
                            ),
                        )
                    )

    # --- HOLD for targets with no actions ---
    acted_targets = {a.target_id for a in actions}
    for t in targets:
        if t.target_id not in acted_targets:
            actions.append(
                ControlAction(
                    target_id=t.target_id,
                    action="HOLD",
                    priority="LOW",
                    params={},
                    rationale="No control action required this round.",
                )
            )

    return CampaignControlPlan(
        round_number=round_number,
        total_cores=total_cores,
        core_allocations=core_allocations,
        actions=actions,
        saturated_targets=saturated_targets,
        boost_candidates=boost_candidates,
    )