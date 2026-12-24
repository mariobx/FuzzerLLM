"""DSPy-powered target triage router (M4 Stage 1b).

Provides a deterministic heuristic classifier (:func:`heuristic_triage`) and
an optional LLM-backed triage path (:func:`triage_target`) that both return a
:class:`TargetTriageDecision` describing how a :class:`TargetCandidate`
should be fuzzed.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from atheris_llm.cost_tracker import CostBudgetExceededError, PipelineCostTracker
from atheris_llm.prompt_loader import load_prompt, parse_llm_json
from atheris_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from atheris_llm.target_ingestion.target_discovery import TargetCandidate

logger = logging.getLogger(__name__)

FuzzStrategy = Literal[
    "stateless_function",
    "stateful_class",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]


class TargetTriageDecision(BaseModel):
    """Decision produced by heuristic or LLM triage for one candidate."""

    is_fuzzable: bool
    ineligibility_reason: str | None = None
    recommended_strategy: FuzzStrategy = "stateless_function"
    risk_score: int = Field(default=5, ge=1, le=10)
    needs_mocking: bool = False
    needs_temp_files: bool = False
    is_async: bool = False
    rationale: str = ""


_NETWORK_DB_SUBPROCESS_MARKERS = (
    "requests.",
    "urllib.",
    "socket.",
    "sqlite3.",
    "httpx.",
    "aiohttp.",
    "subprocess.",
)

_FILE_IO_MARKERS = (
    "open(",
    "Path(",
    "tempfile.",
    "os.path.",
    "shutil.",
)

_PARSER_MARKERS = (
    "json.loads",
    "yaml.",
    "zlib.",
    "struct.unpack",
    "pickle.",
    "xml.",
    "base64.",
)

_GETTER_RE = re.compile(r"^return\s+self\.\w+\s*$")
_SETTER_RE = re.compile(r"^self\.\w+\s*=\s*\S.*$")
_METHOD_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+\w+", re.MULTILINE)
_STATEFUL_ASSIGN_RE = re.compile(r"self\.\w+\s*(?:=[^=]|\+=|-=|\*=|=)")


def _logical_line_count(code: str) -> int:
    """Count non-empty, non-comment logical lines in ``code``."""
    return len(
        [
            line
            for line in code.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    )


def _is_trivial_accessor(code: str) -> bool:
    """True when the body is a single ``return self.x`` or ``self.x = arg``."""
    body_lines: list[str] = []
    for raw in code.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith(("@", "def ", "async def ")):
            continue
        body_lines.append(stripped)
    if len(body_lines) != 1:
        return False
    line = body_lines[0]
    if not (_GETTER_RE.match(line) or _SETTER_RE.match(line)):
        return False
    return _logical_line_count(code) <= 2


def _count_methods(code: str) -> int:
    return len(_METHOD_DEF_RE.findall(code))


def _has_state_mutation(code: str) -> bool:
    return _STATEFUL_ASSIGN_RE.search(code) is not None


def heuristic_triage(candidate: TargetCandidate) -> TargetTriageDecision:
    """Deterministic fallback triage based on candidate code indicators."""
    code = candidate.code or ""
    context_code = candidate.context_code or ""
    entity_type = (candidate.entity_type or "").lower()
    haystack = f"{code}\n{context_code}"

    if entity_type == "async_function" or "async def " in code:
        return TargetTriageDecision(
            is_fuzzable=True,
            recommended_strategy="async_coroutine",
            is_async=True,
            rationale="Target is an async function/coroutine.",
        )

    if any(marker in haystack for marker in _NETWORK_DB_SUBPROCESS_MARKERS):
        return TargetTriageDecision(
            is_fuzzable=True,
            recommended_strategy="mock_isolated",
            needs_mocking=True,
            rationale="Target touches network/DB/subprocess APIs; isolate with mocks.",
        )

    if any(marker in haystack for marker in _FILE_IO_MARKERS):
        return TargetTriageDecision(
            is_fuzzable=True,
            recommended_strategy="file_io_sandbox",
            needs_temp_files=True,
            rationale="Target performs file I/O; run inside a temp-file sandbox.",
        )

    if any(marker in haystack for marker in _PARSER_MARKERS):
        return TargetTriageDecision(
            is_fuzzable=True,
            recommended_strategy="custom_mutator",
            rationale="Target parses/decodes structured input; needs a custom mutator.",
        )

    if _is_trivial_accessor(code):
        return TargetTriageDecision(
            is_fuzzable=False,
            ineligibility_reason=(
                "Trivial one-line getter/setter; no meaningful attack surface."
            ),
            rationale="Body is only a single attribute get/set with <= 2 logical lines.",
        )

    if _has_state_mutation(code) and (
        entity_type == "class" or _count_methods(code) > 1
    ):
        return TargetTriageDecision(
            is_fuzzable=True,
            recommended_strategy="stateful_class",
            rationale="Target mutates instance state; exercise via stateful strategies.",
        )

    return TargetTriageDecision(
        is_fuzzable=True,
        recommended_strategy="stateless_function",
        rationale="No special indicators; treat as a stateless function target.",
    )


def _metrics_summary(candidate: TargetCandidate) -> str:
    metrics = getattr(candidate, "metrics", None)
    if metrics is None:
        return ""
    if isinstance(metrics, str):
        return metrics
    try:
        return json.dumps(metrics, default=str, sort_keys=True)
    except (TypeError, ValueError):
        return str(metrics)


def _record_llm_usage(
    cost_tracker: PipelineCostTracker | None, lm: Any, candidate: TargetCandidate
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
    try:
        cost_tracker.record_llm_call(
            last,
            model_name=str(model_name),
            stage="target_triage",
            prompt_tokens=int(prompt_tokens) if prompt_tokens is not None else None,
            completion_tokens=(
                int(completion_tokens) if completion_tokens is not None else None
            ),
        )
    except Exception as exc:  # noqa: BLE001 - accounting must never break triage
        logger.debug("Failed to record LLM usage for %s: %s", candidate.target_id, exc)


def triage_target(
    candidate: TargetCandidate,
    llm_cfg: StageLLMConfig,
    *,
    cost_tracker: PipelineCostTracker | None = None,
    use_llm: bool = True,
    lm_override: Any = None,
) -> TargetTriageDecision:
    """Triage ``candidate`` via DSPy when enabled, else heuristics.

    Any failure in the LLM path (other than a budget overrun, which is
    always propagated) falls back cleanly to :func:`heuristic_triage`.
    """
    if not use_llm:
        return heuristic_triage(candidate)

    try:
        import dspy

        class TargetTriageSignature(dspy.Signature):
            """Decide how a fuzzing target should be triaged."""

            target_id: str = dspy.InputField(desc="Identifier of the fuzz target.")
            target_signature: str = dspy.InputField(desc="Signature of the target under test.")
            context_code: str = dspy.InputField(desc="Surrounding code context.")
            metrics_summary: str = dspy.InputField(desc="Static/dynamic metrics summary.")
            stage_instructions: str = dspy.InputField(desc="Triage instruction prompt.")
            triage_json: str = dspy.OutputField(desc="Triage decision as JSON.")

        instructions = load_prompt("01_target_triage.md")
        lm = lm_override if lm_override is not None else SYSTEM_CONFIG.build_dspy_lm(llm_cfg)
        predictor = dspy.Predict(TargetTriageSignature)
        with dspy.context(lm=lm):
            pred = predictor(
                target_id=str(getattr(candidate, "target_id", "") or ""),
                target_signature=str(getattr(candidate, "signature", "") or candidate.code or ""),
                context_code=str(getattr(candidate, "context_code", "") or ""),
                metrics_summary=_metrics_summary(candidate),
                stage_instructions=instructions,
            )
        _record_llm_usage(cost_tracker, lm, candidate)
        payload = parse_llm_json(pred.triage_json)
        return TargetTriageDecision.model_validate(payload)
    except CostBudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001 - deliberate clean fallback
        logger.warning("LLM triage failed; falling back to heuristic triage: %s", exc)
        return heuristic_triage(candidate)