"""Adaptive mutation-operator bandit scheduler (MOpt / DARWIN / HavocMAB)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "DEFAULT_OPERATORS",
    "OperatorStats",
    "OperatorScheduleSnapshot",
    "MutationOperatorScheduler",
]

DEFAULT_OPERATORS: tuple[str, ...] = (
    "bitflip",
    "arith",
    "interest",
    "havoc",
    "splice",
    "dict_insert",
    "structure_aware",
    "custom_mutator",
)


@dataclass(frozen=True)
class OperatorStats:
    """Per-operator cumulative statistics and current probability weight."""

    name: str
    pulls: int
    total_reward: float
    edges_found: int
    crashes_found: int
    weight: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "pulls": self.pulls,
            "total_reward": self.total_reward,
            "edges_found": self.edges_found,
            "crashes_found": self.crashes_found,
            "weight": self.weight,
        }


@dataclass(frozen=True)
class OperatorScheduleSnapshot:
    """Immutable snapshot of the scheduler state at a given step."""

    step: int
    algorithm: Literal["exp3", "ucb1"]
    gamma: float
    plateau_steps: int
    top_operator: str
    operators: list[OperatorStats]

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "algorithm": self.algorithm,
            "gamma": self.gamma,
            "plateau_steps": self.plateau_steps,
            "top_operator": self.top_operator,
            "operators": [op.to_dict() for op in self.operators],
        }

    def to_markdown(self) -> str:
        lines = [
            "| Operator | Pulls | Reward | Edges | Crashes | Weight |",
            "|---|---|---|---|---|---|",
        ]
        for op in sorted(self.operators, key=lambda o: o.weight, reverse=True):
            lines.append(
                f"| {op.name} | {op.pulls} | {op.total_reward:.4f} | "
                f"{op.edges_found} | {op.crashes_found} | {op.weight:.4f} |"
            )
        return "\n".join(lines)


class MutationOperatorScheduler:
    """Adaptive bandit scheduler that tunes mutation-operator probabilities."""

    def __init__(
        self,
        operators: Sequence[str] | None = None,
        *,
        algorithm: Literal["exp3", "ucb1"] = "exp3",
        gamma: float = 0.15,
        min_weight: float = 0.02,
        plateau_reset_steps: int = 25,
    ) -> None:
        ops = tuple(operators) if operators is not None else DEFAULT_OPERATORS
        if not ops:
            raise ValueError("operators must be non-empty")
        if len(set(ops)) != len(ops):
            raise ValueError("operators must be unique")
        if not (0.0 < gamma <= 1.0):
            raise ValueError("gamma must be in (0.0, 1.0]")
        if not (0.0 <= min_weight < 1.0 / len(ops)):
            raise ValueError("min_weight must be in [0.0, 1.0/len(operators))")
        if algorithm not in ("exp3", "ucb1"):
            raise ValueError("algorithm must be 'exp3' or 'ucb1'")

        self._operators: tuple[str, ...] = ops
        self._algorithm: Literal["exp3", "ucb1"] = algorithm
        self._gamma: float = gamma
        self._min_weight: float = min_weight
        self._plateau_reset_steps: int = plateau_reset_steps

        self._pulls: dict[str, int] = {op: 0 for op in ops}
        self._total_reward: dict[str, float] = {op: 0.0 for op in ops}
        self._edges: dict[str, int] = {op: 0 for op in ops}
        self._crashes: dict[str, int] = {op: 0 for op in ops}
        self._log_weights: dict[str, float] = {op: 0.0 for op in ops}
        self._ucb_means: dict[str, float] = {op: 0.0 for op in ops}
        self._step: int = 0
        self._plateau_steps: int = 0

    def record_outcome(
        self,
        operator: str,
        *,
        new_edges: int = 0,
        new_features: int = 0,
        new_crashes: int = 0,
        execs: int = 1000,
    ) -> float:
        if operator not in self._pulls:
            raise KeyError(f"unknown operator: {operator!r}")
        new_edges = max(0, new_edges)
        new_features = max(0, new_features)
        new_crashes = max(0, new_crashes)
        execs = max(1, execs)

        raw = (
            1.0 * new_edges
            + 0.25 * new_features
            + 5.0 * new_crashes
        )
        reward = 1.0 - math.exp(-raw / 5.0)

        self._pulls[operator] += 1
        self._total_reward[operator] += reward
        self._edges[operator] += new_edges
        self._crashes[operator] += new_crashes
        self._step += 1

        if self._algorithm == "exp3":
            self._log_weights[operator] += self._gamma * reward
        else:
            self._ucb_means[operator] = (
                self._ucb_means[operator] * (self._pulls[operator] - 1) + reward
            ) / self._pulls[operator]

        if reward == 0.0:
            self._plateau_steps += 1
        else:
            self._plateau_steps = 0

        if self._plateau_steps >= self._plateau_reset_steps:
            self._reset_plateau()

        return reward

    def _reset_plateau(self) -> None:
        uniform = 1.0 / len(self._operators)
        for op in self._operators:
            self._log_weights[op] = (self._log_weights[op] + math.log(uniform)) / 2.0
        self._plateau_steps = 0

    def weights(self) -> dict[str, float]:
        n = len(self._operators)
        if self._algorithm == "exp3":
            max_lw = max(self._log_weights.values())
            exps = [math.exp(self._log_weights[op] - max_lw) for op in self._operators]
            total = sum(exps)
            raw = [e / total for e in exps]
        else:
            total_pulls = sum(self._pulls.values())
            if total_pulls == 0:
                raw = [1.0 / n] * n
            else:
                raw = [self._ucb_means[op] for op in self._operators]
                total = sum(raw)
                if total == 0.0:
                    raw = [1.0 / n] * n
                else:
                    raw = [r / total for r in raw]

        # Enforce min_weight and renormalize
        result = [max(r, self._min_weight) for r in raw]
        total = sum(result)
        result = [r / total for r in result]
        return dict(zip(self._operators, result, strict=True))

    def recommend_next(self) -> str:
        if self._algorithm == "ucb1":
            # Unpulled-first exploration
            for op in self._operators:
                if self._pulls[op] == 0:
                    return op
            # Argmax UCB
            total_pulls = sum(self._pulls.values())
            best_op = self._operators[0]
            best_val = -1.0
            for op in self._operators:
                mean = self._ucb_means[op]
                n = self._pulls[op]
                ucb = mean + math.sqrt(2.0 * math.log(total_pulls + 1) / n)
                if ucb > best_val:
                    best_val = ucb
                    best_op = op
            return best_op
        else:
            # Exp3: highest weight, or unpulled-first
            for op in self._operators:
                if self._pulls[op] == 0:
                    return op
            w = self.weights()
            return max(w, key=lambda k: w[k])

    def snapshot(self) -> OperatorScheduleSnapshot:
        w = self.weights()
        ops = [
            OperatorStats(
                name=op,
                pulls=self._pulls[op],
                total_reward=self._total_reward[op],
                edges_found=self._edges[op],
                crashes_found=self._crashes[op],
                weight=w[op],
            )
            for op in self._operators
        ]
        top = max(ops, key=lambda o: o.weight).name
        return OperatorScheduleSnapshot(
            step=self._step,
            algorithm=self._algorithm,
            gamma=self._gamma,
            plateau_steps=self._plateau_steps,
            top_operator=top,
            operators=ops,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "operators": list(self._operators),
            "algorithm": self._algorithm,
            "gamma": self._gamma,
            "min_weight": self._min_weight,
            "plateau_reset_steps": self._plateau_reset_steps,
            "pulls": dict(self._pulls),
            "total_reward": dict(self._total_reward),
            "edges": dict(self._edges),
            "crashes": dict(self._crashes),
            "log_weights": dict(self._log_weights),
            "ucb_means": dict(self._ucb_means),
            "step": self._step,
            "plateau_steps": self._plateau_steps,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MutationOperatorScheduler:
        sched = cls(
            data["operators"],
            algorithm=data["algorithm"],
            gamma=data["gamma"],
            min_weight=data["min_weight"],
            plateau_reset_steps=data["plateau_reset_steps"],
        )
        sched._pulls = dict(data["pulls"])
        sched._total_reward = dict(data["total_reward"])
        sched._edges = dict(data["edges"])
        sched._crashes = dict(data["crashes"])
        sched._log_weights = dict(data["log_weights"])
        sched._ucb_means = dict(data["ucb_means"])
        sched._step = data["step"]
        sched._plateau_steps = data["plateau_steps"]
        return sched
