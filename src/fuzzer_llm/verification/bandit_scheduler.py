"""UCB1 + Coverage-Velocity Power Scheduler for FuzzerLLM Arena.

Pure-stdlib, 100% static/offline module implementing an UCB1 bandit
scheduler that dynamically allocates CPU cores and fuzzing energy across
multiple targets / sanitizer lanes.  Inspired by EcoFuzz / Entropic /
BandFuzz (CCS '24-'25).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "TargetTelemetryState",
    "AllocationDecision",
    "BanditScheduleReport",
    "compute_target_reward",
    "allocate_bandit_cores",
    "compute_fox_control_weight",
]


@dataclass
class TargetTelemetryState:
    """Per-target telemetry snapshot used by the bandit scheduler."""

    target_id: str
    current_cores: int
    execs_total: int
    execs_per_sec: float
    cov_edges: int
    recent_edge_gain: int
    plateau_secs: float
    crashes_found: int
    static_roi_score: float = 1.0
    pulls: int = 1
    distance_progress: float = 0.0
    fishfuzz_score: float = 0.0


@dataclass
class AllocationDecision:
    """A single target's allocation decision produced by the scheduler."""

    target_id: str
    previous_cores: int
    recommended_cores: int
    delta_cores: int
    reward_score: float
    ucb1_score: float
    energy_share: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "previous_cores": self.previous_cores,
            "recommended_cores": self.recommended_cores,
            "delta_cores": self.delta_cores,
            "reward_score": self.reward_score,
            "ucb1_score": self.ucb1_score,
            "energy_share": self.energy_share,
            "rationale": self.rationale,
        }


@dataclass
class BanditScheduleReport:
    """Aggregate report for one scheduling round."""

    total_cores: int
    total_rounds: int
    exploration_c: float
    decisions: list[AllocationDecision] = field(default_factory=list)
    rebalanced: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cores": self.total_cores,
            "total_rounds": self.total_rounds,
            "exploration_c": self.exploration_c,
            "decisions": [d.to_dict() for d in self.decisions],
            "rebalanced": self.rebalanced,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Bandit Schedule Report")
        lines.append("")
        lines.append(f"- **Total cores:** {self.total_cores}")
        lines.append(f"- **Total rounds:** {self.total_rounds}")
        lines.append(f"- **Exploration constant (c):** {self.exploration_c:.4f}")
        lines.append(f"- **Rebalanced:** {'Yes' if self.rebalanced else 'No'}")
        lines.append("")
        lines.append("| Target | Prev Cores | Rec Cores | Delta | Reward | UCB1 | Energy Share | Rationale |")
        lines.append("|--------|-----------:|----------:|------:|-------:|-----:|-------------:|-----------|")
        for d in self.decisions:
            lines.append(
                f"| {d.target_id} | {d.previous_cores} | {d.recommended_cores} "
                f"| {d.delta_cores:+d} | {d.reward_score:.4f} | {d.ucb1_score:.4f} "
                f"| {d.energy_share:.4f} | {d.rationale} |"
            )
        lines.append("")
        return "\n".join(lines)


def compute_fox_control_weight(
    distance_progress: float,
    plateau_secs: float,
    fishfuzz_score: float = 0.0,
) -> float:
    """Compute the bounded FOX stochastic control weight.

    The returned weight is strictly finite and non-negative.  Non-finite
    inputs, or a non-finite/negative computed weight, yield ``0.0``.
    """
    if not (
        math.isfinite(distance_progress)
        and math.isfinite(plateau_secs)
        and math.isfinite(fishfuzz_score)
    ):
        return 0.0

    distance_term = 0.75 * math.log1p(max(0.0, distance_progress))
    fishfuzz_term = 0.5 * math.log1p(max(0.0, fishfuzz_score))
    plateau_factor = math.exp(-max(0.0, plateau_secs) / 300.0)
    weight = (distance_term + fishfuzz_term) * plateau_factor

    if not math.isfinite(weight) or weight < 0.0:
        return 0.0
    return weight


def compute_target_reward(state: TargetTelemetryState) -> float:
    """Compute a strictly finite, non-negative reward score for a target.

    Combines:
      - Normalized recent edge gain: ``log1p(recent_edge_gain)``
      - Crash bonus: ``2.0 * log1p(crashes_found)``
      - Static ROI: ``0.5 * log1p(max(0.0, static_roi_score))``
      - Plateau decay penalty: ``exp(-plateau_secs / 300.0)``
      - FOX control weight when directed progress/FishFuzz priority exists.
    """
    edge_term = math.log1p(max(0, state.recent_edge_gain))
    crash_term = 2.0 * math.log1p(max(0, state.crashes_found))
    roi_term = 0.5 * math.log1p(max(0.0, state.static_roi_score))
    plateau_factor = math.exp(-max(0.0, state.plateau_secs) / 300.0)

    reward = (edge_term + crash_term + roi_term) * plateau_factor
    if state.distance_progress > 0.0 or state.fishfuzz_score > 0.0:
        reward += compute_fox_control_weight(
            state.distance_progress,
            state.plateau_secs,
            state.fishfuzz_score,
        )
    if not math.isfinite(reward) or reward < 0.0:
        return 0.0
    return reward


def allocate_bandit_cores(
    states: list[TargetTelemetryState],
    total_cores: int,
    *,
    total_rounds: int = 10,
    exploration_c: float = 1.414,
    min_cores_per_target: int = 1,
) -> BanditScheduleReport:
    """Allocate ``total_cores`` across targets using UCB1 + Largest-Remainder.

    Raises ``ValueError`` if ``states`` is empty or ``total_cores < 1``.
    Guarantees ``sum(d.recommended_cores) == total_cores``.
    """
    if not states:
        raise ValueError("states must be non-empty")
    if total_cores < 1:
        raise ValueError("total_cores must be >= 1")

    n = len(states)
    log_rounds = math.log(max(2, total_rounds))

    rewards: list[float] = []
    ucb1_scores: list[float] = []
    for s in states:
        r = compute_target_reward(s)
        rewards.append(r)
        ucb1 = r + exploration_c * math.sqrt(log_rounds / max(1, s.pulls))
        ucb1_scores.append(ucb1)

    total_ucb1 = sum(ucb1_scores)
    if total_ucb1 <= 0.0:
        energy_shares = [1.0 / n] * n
    else:
        energy_shares = [u / total_ucb1 for u in ucb1_scores]

    # Largest-Remainder apportionment with min_cores_per_target floor.
    if total_cores >= n * min_cores_per_target:
        # Reserve min_cores for each target, then distribute the remainder.
        reserved = min_cores_per_target * n
        remaining = total_cores - reserved
        # Proportional shares of the remaining cores.
        raw_shares = [share * remaining for share in energy_shares]
        floors = [int(math.floor(x)) for x in raw_shares]
        remainders = [raw_shares[i] - floors[i] for i in range(n)]
        # Distribute leftover cores by largest remainder.
        leftover = remaining - sum(floors)
        # Sort indices by remainder descending; break ties by index.
        order = sorted(range(n), key=lambda i: (-remainders[i], i))
        for i in range(leftover):
            floors[order[i]] += 1
        recommended = [floors[i] + min_cores_per_target for i in range(n)]
    else:
        # Not enough cores to give every target the minimum; give min to
        # the top targets by UCB1 score, 0 to the rest.
        order = sorted(range(n), key=lambda i: (-ucb1_scores[i], i))
        recommended = [0] * n
        for rank, idx in enumerate(order):
            if rank < total_cores:
                recommended[idx] = 1
            else:
                break

    decisions: list[AllocationDecision] = []
    rebalanced = False
    for i, s in enumerate(states):
        rec = recommended[i]
        delta = rec - s.current_cores
        if delta != 0:
            rebalanced = True
        if delta > 0:
            rationale = f"Scaling up by {delta} cores (UCB1={ucb1_scores[i]:.4f})"
        elif delta < 0:
            rationale = f"Scaling down by {-delta} cores (plateau/stalled)"
        else:
            rationale = "Stable allocation"
        decisions.append(
            AllocationDecision(
                target_id=s.target_id,
                previous_cores=s.current_cores,
                recommended_cores=rec,
                delta_cores=delta,
                reward_score=rewards[i],
                ucb1_score=ucb1_scores[i],
                energy_share=energy_shares[i],
                rationale=rationale,
            )
        )

    return BanditScheduleReport(
        total_cores=total_cores,
        total_rounds=total_rounds,
        exploration_c=exploration_c,
        decisions=decisions,
        rebalanced=rebalanced,
    )