"""EvoGFuzz-style Adaptive Coverage-Weighted Grammar Sampling.

Pure stdlib, 100% offline, deterministic with caller-provided rng.
Maintains per-template weights that are updated based on coverage feedback
(edge deltas) using exponential decay and clamped positive reward.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any


@dataclass
class TemplateWeight:
    """Tracking state for a single grammar template's adaptive weight."""

    template_id: str
    weight: float = 1.0
    cumulative_edges: int = 0
    selections: int = 0
    last_delta: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "weight": self.weight,
            "cumulative_edges": self.cumulative_edges,
            "selections": self.selections,
            "last_delta": self.last_delta,
        }


def _extract_template_ids(grammar: Any) -> list[str]:
    """Extract template IDs from a MinedGrammar object or a list of templates/dicts."""
    ids: list[str] = []

    # MinedGrammar with .templates attribute
    if hasattr(grammar, "templates"):
        for tpl in grammar.templates:
            tid = getattr(tpl, "template_id", None)
            if tid is None and isinstance(tpl, dict):
                tid = tpl.get("template_id") or tpl.get("id")
            if tid is not None:
                ids.append(str(tid))
        return ids

    # Plain list of templates or dicts
    if isinstance(grammar, (list, tuple)):
        for tpl in grammar:
            tid = getattr(tpl, "template_id", None)
            if tid is None and isinstance(tpl, dict):
                tid = tpl.get("template_id") or tpl.get("id")
            if tid is not None:
                ids.append(str(tid))
        return ids

    return ids


def init_template_weights(grammar: Any) -> dict[str, TemplateWeight]:
    """Initialize uniform weights for all templates in the grammar."""
    weights: dict[str, TemplateWeight] = {}
    for tid in _extract_template_ids(grammar):
        weights[tid] = TemplateWeight(template_id=tid, weight=1.0)
    return weights


def update_template_weights(
    grammar: Any,
    edge_deltas: dict[str, int | float],
    *,
    weights: dict[str, TemplateWeight] | None = None,
    decay: float = 0.9,
    reward_scale: float = 1.0,
    min_weight: float = 0.05,
    max_weight: float = 100.0,
) -> dict[str, TemplateWeight]:
    """Apply exponential decay then add clamped positive coverage reward.

    For each template:
      1. Decay: w = max(min_weight, w * decay)
      2. Reward: if delta is finite and positive, add reward_scale * delta
      3. Clamp to [min_weight, max_weight]

    Returns the updated weights dict (mutates in-place if provided).
    """
    if weights is None:
        weights = init_template_weights(grammar)

    all_ids = _extract_template_ids(grammar)

    for tid in all_ids:
        if tid not in weights:
            weights[tid] = TemplateWeight(template_id=tid, weight=1.0)

    # Apply decay to all known templates
    for tw in weights.values():
        tw.weight = max(min_weight, tw.weight * decay)

    # Apply positive coverage rewards from edge_deltas
    for tid, delta in edge_deltas.items():
        if tid not in weights:
            continue
        tw = weights[tid]

        # Safely convert to float, ignoring NaN/Inf/negative
        try:
            fval = float(delta)
        except (TypeError, ValueError):
            continue

        if math.isnan(fval) or math.isinf(fval):
            continue

        if fval > 0.0:
            reward = reward_scale * fval
            tw.weight += reward
            tw.cumulative_edges += int(fval)

        tw.last_delta = delta

        # Clamp
        tw.weight = max(min_weight, min(max_weight, tw.weight))

    return weights


def sample_weighted_template(
    grammar: Any,
    weights: dict[str, TemplateWeight],
    rng: random.Random | None = None,
) -> Any | None:
    """Deterministic weighted roulette sampling over valid templates.

    Increments `selections` on the chosen TemplateWeight.
    Returns None cleanly on empty grammar or no valid weights.
    """
    if rng is None:
        rng = random.Random(0)

    all_ids = _extract_template_ids(grammar)
    if not all_ids:
        return None

    # Build population and weight lists from templates that have weight entries
    population: list[str] = []
    weight_list: list[float] = []

    for tid in all_ids:
        tw = weights.get(tid)
        if tw is not None and tw.weight > 0.0:
            population.append(tid)
            weight_list.append(tw.weight)

    if not population:
        return None

    # Weighted roulette using rng.choices (deterministic with seeded rng)
    chosen_id = rng.choices(population, weights=weight_list, k=1)[0]

    # Increment selections counter
    tw = weights[chosen_id]
    tw.selections += 1

    # Return the TemplateWeight for the chosen template
    return tw


def select_top_templates(
    grammar: Any,
    weights: dict[str, TemplateWeight],
    k: int = 5,
) -> list[Any]:
    """Return the top-k templates sorted by weight (descending).

    Returns a list of TemplateWeight objects.
    """
    all_ids = _extract_template_ids(grammar)
    entries: list[TemplateWeight] = []

    for tid in all_ids:
        tw = weights.get(tid)
        if tw is not None:
            entries.append(tw)

    # Sort by weight descending, break ties by template_id for determinism
    entries.sort(key=lambda tw: (-tw.weight, tw.template_id))

    return entries[:k]