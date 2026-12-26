"""Wave H M544: Coverage plateau and blocker auto-remediation orchestrator.

Pure stdlib, fully offline, deterministic. Produces a priority-ordered,
deduplicated remediation plan from a PlateauSignal.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "PlateauSignal",
    "RemediationAction",
    "plan_plateau_remediation",
]

_ACTION_KINDS = frozenset(
    {
        "z3_smt_solve",
        "auto_dict_extract",
        "g2fuzz_seed_boost",
        "adaptive_grammar_mutate",
        "switch_power_schedule",
        "corpus_distill_cmin",
        "rss_leak_isolate",
        "stateful_sequence_expand",
    }
)

_SCHEDULE_ROTATION = {"explore": "fast", "fast": "coe", "coe": "rare"}


@dataclass
class PlateauSignal:
    target_id: str
    stalled_intervals: int
    edge_gain_last_window: int = 0
    corpus_count: int = 0
    blocker_kinds: list[str] = field(default_factory=list)
    current_schedule: str = "explore"
    execs_per_sec: float = 0.0
    has_dict: bool = False
    rss_leaking: bool = False


@dataclass
class RemediationAction:
    priority: int
    kind: str
    target_id: str
    params: dict[str, Any]
    rationale: str

    def __post_init__(self) -> None:
        if self.kind not in _ACTION_KINDS:
            raise ValueError(f"unknown remediation kind: {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "priority": int(self.priority),
            "kind": self.kind,
            "target_id": self.target_id,
            "params": dict(self.params),
            "rationale": self.rationale,
        }


def _clean_int(value: Any, default: int = 0) -> int:
    """Coerce to int, sanitizing NaN/Inf/negative/bad types to safe values."""
    try:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, float):
            if math.isnan(value) or math.isinf(value):
                return default
            value = int(value)
        out = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return out if out >= 0 else default


def _clean_float(value: Any, default: float = 0.0) -> float:
    """Coerce to non-negative finite float."""
    try:
        out = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if math.isnan(out) or math.isinf(out) or out < 0.0:
        return default
    return out


def _clean_blockers(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            key = item.strip().lower()
            if key and key not in seen:
                seen.add(key)
                out.append(key)
    return out


def plan_plateau_remediation(
    signal: PlateauSignal,
    *,
    stall_threshold: int = 3,
    corpus_bloat_threshold: int = 2000,
) -> list[RemediationAction]:
    """Return a deterministic, priority-ordered remediation plan.

    Returns an empty list for healthy campaigns (not stalled and not leaking).
    """
    target_id = str(signal.target_id) if signal.target_id is not None else ""
    stalled = _clean_int(signal.stalled_intervals)
    corpus_count = _clean_int(signal.corpus_count)
    edge_gain = _clean_int(signal.edge_gain_last_window)
    eps = _clean_float(signal.execs_per_sec)
    stall_threshold = max(1, _clean_int(stall_threshold, 3) or 3)
    corpus_bloat_threshold = max(1, _clean_int(corpus_bloat_threshold, 2000) or 2000)
    blockers = _clean_blockers(signal.blocker_kinds)
    has_dict = bool(signal.has_dict)
    rss_leaking = bool(signal.rss_leaking)
    schedule = signal.current_schedule if isinstance(signal.current_schedule, str) else "explore"
    schedule = schedule.strip().lower() or "explore"

    if stalled < stall_threshold and not rss_leaking:
        return []

    actions: list[RemediationAction] = []
    queued: set[str] = set()

    def add(kind: str, params: dict[str, Any], rationale: str) -> bool:
        if kind in queued:
            return False
        if kind not in _ACTION_KINDS:
            return False
        queued.add(kind)
        actions.append(
            RemediationAction(
                priority=0,  # assigned after ordering
                kind=kind,
                target_id=target_id,
                params=params,
                rationale=rationale,
            )
        )
        return True

    blocker_set = set(blockers)

    # 1) Memory leak isolation is always highest priority.
    if rss_leaking:
        add(
            "rss_leak_isolate",
            {"reason": "rss_growth_detected"},
            "RSS growth detected; isolate leaking worker before further fuzzing.",
        )

    # 2) Magic bytes / checksum blockers -> SMT solve + dictionary extraction.
    if blocker_set & {"magic_bytes", "checksum"}:
        add(
            "z3_smt_solve",
            {"blockers": sorted(blocker_set & {"magic_bytes", "checksum"})},
            "Structured magic/checksum blockers benefit from SMT constraint solving.",
        )
        if not has_dict:
            add(
                "auto_dict_extract",
                {"source": "z3_smt_solve"},
                "No dictionary present; extract tokens from solved constraints.",
            )

    # 3) Grammar/syntax blockers -> grammar-aware mutation + seed boost.
    if "grammar_syntax" in blocker_set:
        add(
            "adaptive_grammar_mutate",
            {"mode": "adaptive", "blockers": ["grammar_syntax"]},
            "Grammar/syntax blocker detected; switch to grammar-aware mutation.",
        )
        add(
            "g2fuzz_seed_boost",
            {"boost_factor": 2},
            "Seed boost complementary to grammar-aware mutation for syntax blockers.",
        )

    # 4) Stateful sequence blockers -> sequence expansion.
    if "stateful_sequence" in blocker_set:
        add(
            "stateful_sequence_expand",
            {"depth": max(2, stalled)},
            "Stateful sequence blocker detected; expand stateful sequence exploration.",
        )

    # 5) Corpus bloat -> cmin distillation.
    if corpus_count >= corpus_bloat_threshold:
        add(
            "corpus_distill_cmin",
            {"corpus_count": corpus_count, "threshold": corpus_bloat_threshold},
            "Corpus exceeds bloat threshold; distill with cmin to reduce overhead.",
        )

    # 6) Deep branch or prolonged stall -> rotate power schedule.
    prolonged_stall = stalled >= stall_threshold
    if "deep_branch" in blocker_set or prolonged_stall:
        next_schedule = _SCHEDULE_ROTATION.get(schedule, "fast")
        add(
            "switch_power_schedule",
            {"from": schedule, "to": next_schedule, "execs_per_sec": eps},
            "Deep branch or prolonged stall; rotate power schedule to diversify energy.",
        )

    # 7) Fallback seed boost if no blocker-specific seed action was queued.
    if "g2fuzz_seed_boost" not in queued:
        add(
            "g2fuzz_seed_boost",
            {"boost_factor": 2, "reason": "fallback", "edge_gain_last_window": edge_gain},
            "No blocker-specific seed action queued; apply seed boost as fallback.",
        )

    # Assign deterministic priorities 1..N in emission order.
    for idx, action in enumerate(actions, start=1):
        action.priority = idx
    return actions