"""Stage 2 DSPy harness synthesizer with 1-shot schema self-correction.

Synthesizes an ``AtherisHarnessSpec`` for a triaged target via a DSPy
signature.  When the first attempt fails schema/AST validation, a single
1-shot self-correction pass is run with the validation error fed back to
the model.  If the corrected output still fails validation, a
``HarnessSynthesisError`` is raised.  Cost-budget overruns are always
propagated, never swallowed.
"""

from __future__ import annotations

from typing import Any

from atheris_llm.cost_tracker import PipelineCostTracker
from atheris_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.prompt_loader import build_schema_system_prompt, parse_llm_json
from atheris_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from atheris_llm.target_ingestion.dspy_target_router import TargetTriageDecision
from atheris_llm.target_ingestion.target_discovery import TargetCandidate


class HarnessSynthesisError(RuntimeError):
    """Raised when synthesis fails even after the 1-shot self-correction pass."""


def _extract_last_usage(lm: Any) -> dict[str, Any] | None:
    """Safely inspect ``lm.history``'s last item for a usage dict/object.

    Never raises: returns ``None`` when history is missing/empty or the
    usage entry cannot be normalized to a dict.
    """
    history = getattr(lm, "history", None)
    if not history:
        return None
    try:
        last = history[-1]
    except (TypeError, IndexError, KeyError):
        return None
    usage: Any = last.get("usage") if isinstance(last, dict) else getattr(last, "usage", None)
    if usage is None:
        return None
    if isinstance(usage, dict):
        return dict(usage)
    if hasattr(usage, "model_dump"):
        dumped = usage.model_dump()
        if isinstance(dumped, dict):
            return dumped
    if isinstance(usage, (int, float, str, bytes, bytearray)):
        return None
    try:
        return dict(usage)
    except (TypeError, ValueError):
        return None


def _validate_candidate_json(raw_text: str) -> tuple[AtherisHarnessSpec | None, str | None]:
    """Parse and validate a candidate spec JSON string.

    Returns ``(spec, None)`` when the output parses, matches the
    ``AtherisHarnessSpec`` schema, and passes harness AST validation;
    otherwise ``(None, error_message)``.
    """
    try:
        data = parse_llm_json(raw_text)
    except ValueError as exc:
        return None, f"JSON parse error: {exc}"
    try:
        spec = AtherisHarnessSpec.model_validate(data)
    except ValueError as exc:  # pydantic ValidationError subclasses ValueError
        return None, f"Schema validation error: {exc}"
    result = validate_harness_spec(spec)
    if not result.is_valid:
        issues = "; ".join(f"[{issue.code}] {issue.message}" for issue in result.issues)
        return None, f"Harness AST validation errors: {issues or 'unknown'}"
    return spec, None


def _record_llm_usage(cost_tracker: PipelineCostTracker | None, lm: Any) -> None:
    """Record the most recent LLM call against the cost tracker, if provided.

    Budget overruns raised by the tracker propagate to the caller
    unconditionally (see ``CostBudgetExceededError``).
    """
    if cost_tracker is None:
        return
    usage = _extract_last_usage(lm) or {}
    history = getattr(lm, "history", None)
    last = history[-1] if history else {}
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    cost_tracker.record_llm_call(
        last,
        model_name=str(getattr(lm, "model", None) or ""),
        stage="synthesize",
        prompt_tokens=int(prompt_tokens) if prompt_tokens is not None else None,
        completion_tokens=(
            int(completion_tokens) if completion_tokens is not None else None
        ),
    )


def synthesize_harness_spec(
    candidate: TargetCandidate,
    triage: TargetTriageDecision,
    llm_cfg: StageLLMConfig,
    kb_context: str = "",
    *,
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
) -> tuple[AtherisHarnessSpec, str | None]:
    """Synthesize a harness spec for ``candidate``, with 1-shot self-correction.

    Returns ``(spec, None)`` when the first attempt validates, or
    ``(spec, error_msg)`` when the self-correction pass rescued an initially
    broken output (``error_msg`` is the initial validation error that
    triggered correction).  Raises ``HarnessSynthesisError`` if the
    corrected output still fails validation; ``CostBudgetExceededError``
    is always re-raised.
    """
    import dspy  # Lazy import: dspy is only needed when actually synthesizing.

    class HarnessSynthesisSignature(dspy.Signature):
        """Synthesize an AtherisHarnessSpec JSON document for a triaged target."""

        target_id: str = dspy.InputField(desc="Identifier of the fuzz target.")
        strategy: str = dspy.InputField(desc="Recommended fuzzing strategy from triage.")
        module_import: str = dspy.InputField(desc="Import path of the target module.")
        target_signature: str = dspy.InputField(desc="Signature of the target under test.")
        context_code: str = dspy.InputField(desc="Surrounding code context.")
        kb_context: str = dspy.InputField(desc="Retrieved Atheris KB context snippets.")
        stage_instructions: str = dspy.InputField(desc="Synthesis instruction prompt.")
        spec_json: str = dspy.OutputField(desc="AtherisHarnessSpec instance as JSON.")

    class SchemaCorrectionSignature(dspy.Signature):
        """Fix a broken AtherisHarnessSpec JSON document given its validation error."""

        broken_output: str = dspy.InputField(desc="The invalid spec JSON to repair.")
        validation_error: str = dspy.InputField(desc="Error describing why it is invalid.")
        stage_instructions: str = dspy.InputField(desc="Self-correction instruction prompt.")
        spec_json: str = dspy.OutputField(desc="Corrected AtherisHarnessSpec JSON.")

    synth_instructions = build_schema_system_prompt("02_harness_synthesis.md", AtherisHarnessSpec)
    lm = lm_override if lm_override is not None else SYSTEM_CONFIG.build_dspy_lm(llm_cfg)

    synthesizer = dspy.Predict(HarnessSynthesisSignature)
    with dspy.context(lm=lm):
        pred = synthesizer(
            target_id=str(candidate.target_id),
            strategy=str(triage.recommended_strategy),
            module_import=str(candidate.module_import),
            target_signature=str(candidate.signature),
            context_code=str(candidate.context_code),
            kb_context=kb_context,
            stage_instructions=synth_instructions,
        )
        raw_out = pred.spec_json
        _record_llm_usage(cost_tracker, lm)

    spec, error_msg = _validate_candidate_json(raw_out)
    if spec is not None and error_msg is None:
        return spec, None

    # 1-shot self-correction: feed the initial validation error back to the LLM.
    corr_instructions = build_schema_system_prompt(
        "03_schema_self_correction.md", AtherisHarnessSpec
    ).replace("{validation_error}", error_msg or "")
    corrector = dspy.Predict(SchemaCorrectionSignature)
    with dspy.context(lm=lm):
        corr_pred = corrector(
            broken_output=raw_out,
            validation_error=error_msg or "",
            stage_instructions=corr_instructions,
        )
        corr_out = corr_pred.spec_json
        _record_llm_usage(cost_tracker, lm)

    corrected_spec, corr_error = _validate_candidate_json(corr_out)
    if corrected_spec is not None and corr_error is None:
        return corrected_spec, error_msg

    raise HarnessSynthesisError(f"Synthesis failed after self-correction: {corr_error}")