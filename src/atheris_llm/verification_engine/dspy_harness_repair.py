"""Stage 5: LLM-driven repair of Atheris harness specs via a dspy Predict call.

This module wraps a single repair attempt: it takes a broken
:class:`AtherisHarnessSpec`, a failure diagnostic, optional knowledge-base
context and a summary of prior attempts, and asks the LLM (through dspy) to
emit a repaired spec.

Cycle awareness: when the caller signals that the same spec shape keeps being
regenerated (oscillation), the instructions gain an explicit anti-oscillation
warning and the sampling temperature is floored at 0.5 to push the model away
from the stale mode.

Cost governance: every LLM call is charged against the shared
:class:`PipelineCostTracker` under ``stage="repair"``; a
:class:`CostBudgetExceededError` is always re-raised so the pipeline can halt
rather than silently overspend.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from atheris_llm.cost_tracker import PipelineCostTracker
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.prompt_loader import build_schema_system_prompt, parse_llm_json
from atheris_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from atheris_llm.target_ingestion.target_discovery import TargetCandidate


def _record_repair_usage(
    cost_tracker: PipelineCostTracker | None, lm: Any
) -> None:
    """Best-effort usage recording from ``lm.history[-1]`` (never raises)."""
    if cost_tracker is None:
        return
    history = getattr(lm, "history", None)
    if not history:
        return
    last = history[-1]
    usage = last.get("usage") if isinstance(last, dict) else None
    if not isinstance(usage, dict):
        return
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    model_name = getattr(lm, "model", None) or ""
    cost_tracker.record_llm_call(
        last,
        model_name=str(model_name),
        stage="repair",
        prompt_tokens=int(prompt_tokens) if prompt_tokens is not None else None,
        completion_tokens=(
            int(completion_tokens) if completion_tokens is not None else None
        ),
    )


def repair_harness_spec(
    spec: AtherisHarnessSpec,
    candidate: TargetCandidate,
    diagnostic: str,
    kb_context: str,
    prior_attempts: list[dict[str, Any]],
    llm_cfg: StageLLMConfig,
    *,
    temperature_override: float | None = None,
    cycle_detected: bool = False,
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
) -> AtherisHarnessSpec:
    """Ask the LLM to produce a repaired harness spec.

    Args:
        spec: The currently broken harness spec to repair.
        candidate: The fuzz target the harness wraps.
        diagnostic: Preflight/regression diagnostic describing the failure.
        kb_context: Rendered knowledge-base context to ground the repair.
        prior_attempts: Summaries of previously rejected repair attempts.
        llm_cfg: Stage LLM configuration (model, temperature, budget knobs).
        temperature_override: Optional explicit sampling temperature.
        cycle_detected: Whether an oscillation cycle was detected upstream.
        cost_tracker: Optional shared pipeline cost tracker for usage accounting.
        lm_override: Optional pre-built ``dspy.LM`` (mainly for tests).

    Returns:
        A validated :class:`AtherisHarnessSpec` reconstructed from the LLM output.

    Raises:
        CostBudgetExceededError: Always re-raised when the cost budget is hit.
        ValueError: When the LLM output cannot be parsed or fails schema validation.
    """
    import dspy

    class HarnessRepairSignature(dspy.Signature):
        """Repair a broken Atheris harness specification."""

        target_id: str = dspy.InputField(desc="Identifier of the fuzz target.")
        context_code: str = dspy.InputField(desc="Surrounding code context for the target.")
        broken_spec_json: str = dspy.InputField(desc="JSON of the broken harness spec.")
        diagnostic: str = dspy.InputField(desc="Failure diagnostic from preflight/audit.")
        kb_context: str = dspy.InputField(desc="Relevant knowledge-base context.")
        prior_attempts_summary: str = dspy.InputField(
            desc="Summary of previously rejected repair attempts."
        )
        stage_instructions: str = dspy.InputField(desc="Schema and repair instructions.")
        repaired_spec_json: str = dspy.OutputField(desc="JSON of the repaired harness spec.")

    instructions = build_schema_system_prompt("04_harness_repair.md", AtherisHarnessSpec)

    effective_temp: float = (
        temperature_override if temperature_override is not None else llm_cfg.temperature
    )
    if cycle_detected:
        instructions += (
            "\n\nWARNING: An oscillation cycle has been detected. Your previous repairs "
            "have produced specs that were already tried and rejected. Do NOT regenerate "
            "a variation of the previously failed spec. Take a fundamentally different "
            "approach: change the fuzzing strategy, input generation logic, or harness "
            "structure rather than tweaking the same idea."
        )
        effective_temp = max(0.5, effective_temp)

    lm = lm_override if lm_override is not None else SYSTEM_CONFIG.build_dspy_lm(
        llm_cfg.model_copy(update={"temperature": effective_temp})
    )

    prior_summary = json.dumps(prior_attempts, indent=2, default=str)

    predictor = dspy.Predict(HarnessRepairSignature)
    with dspy.context(lm=lm):
        pred = predictor(
            target_id=str(getattr(candidate, "target_id", "") or ""),
            context_code=str(getattr(candidate, "context_code", "") or ""),
            broken_spec_json=spec.model_dump_json(),
            diagnostic=diagnostic,
            kb_context=kb_context,
            prior_attempts_summary=prior_summary,
            stage_instructions=instructions,
        )

    _record_repair_usage(cost_tracker, lm)

    try:
        payload = parse_llm_json(pred.repaired_spec_json)
    except ValueError as exc:
        raise ValueError(f"Repair output was not valid JSON: {exc}") from exc

    try:
        return AtherisHarnessSpec.model_validate(payload)
    except ValidationError as exc:
        raise ValueError(f"Repaired spec failed schema validation: {exc}") from exc


__all__ = ["repair_harness_spec"]