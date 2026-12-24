"""M5 offline pytest suite for the dspy-based harness synthesizer.

Covers four cases:
1. First-pass valid JSON -> (spec, None).
2. Invalid first output triggers one-shot self-correction -> (spec, initial_error).
3. Both passes invalid -> HarnessSynthesisError.
4. CostBudgetExceededError on first call -> propagates immediately.

All LLM interaction is mocked via monkeypatch.setattr("dspy.Predict", ...);
no network access, no skipped tests.
"""

import json
from types import SimpleNamespace

import pytest

from atheris_llm.cost_tracker import CostBudgetExceededError
from atheris_llm.harness_synthesis.dspy_harness_synthesizer import (
    HarnessSynthesisError,
    synthesize_harness_spec,
)
from atheris_llm.system_config import StageLLMConfig
from atheris_llm.target_ingestion.dspy_target_router import TargetTriageDecision
from atheris_llm.target_ingestion.target_discovery import TargetCandidate

_VALID_BODY = (
    "s = fdp.ConsumeUnicodeNoSurrogates(64)\n"
    "out = parse(s)\n"
    "assert isinstance(out, str)"
)
_INVALID_BODY = (
    "d = fdp.ConsumeDict()\n"
    "out = parse(d)\n"
    "assert out is not None"
)

VALID_SPEC_JSON = json.dumps(
    {
        "target_id": "pkg.mod:parse",
        "is_fuzzable": True,
        "strategy": "stateless_function",
        "target_import_module": "pkg.mod",
        "target_callable": "parse",
        "expected_exceptions": ["ValueError"],
        "test_one_input_body": _VALID_BODY,
        "invariants": ["returns str"],
    }
)

INVALID_SPEC_JSON = json.dumps(
    {
        "target_id": "pkg.mod:parse",
        "is_fuzzable": True,
        "strategy": "stateless_function",
        "target_import_module": "pkg.mod",
        "target_callable": "parse",
        "expected_exceptions": ["ValueError"],
        "test_one_input_body": _INVALID_BODY,
        "invariants": ["returns str"],
    }
)


def _build(cls, **kwargs):
    """Construct cls(**kwargs), falling back to a duck-typed stub."""
    try:
        return cls(**kwargs)
    except TypeError:
        return SimpleNamespace(**kwargs)


def _candidate():
    return _build(
        TargetCandidate,
        target_id="pkg.mod:parse",
        slug="parse",
        entity_type="function",
        name="parse",
        file_path="pkg/mod.py",
        module_import="pkg.mod",
        source_root="src",
        signature="def parse(s: str) -> str:",
        code="def parse(s: str) -> str: return s",
        context_code="",
    )


def _triage():
    return _build(
        TargetTriageDecision,
        is_fuzzable=True,
        recommended_strategy="stateless_function",
        rationale="plain deterministic parser",
    )


def _llm_cfg():
    return _build(StageLLMConfig, stage="synthesize", model="test-model", asked_model="test-model")


def _install_predict(monkeypatch, responses):
    """Patch dspy.Predict so each call pops the next queued response.

    A queued Exception instance is raised instead of returned, letting us
    simulate upstream failures (e.g. cost budget exhaustion).
    """
    calls = []
    queue = list(responses)

    def factory(*args, **kwargs):
        def _predict(**inner_kwargs):
            calls.append(inner_kwargs)
            if not queue:
                raise AssertionError("unexpected extra dspy.Predict call")
            payload = queue.pop(0)
            if isinstance(payload, Exception):
                raise payload
            return SimpleNamespace(spec_json=payload)

        return _predict

    monkeypatch.setattr("dspy.Predict", factory)
    return calls


def test_first_pass_valid_json_returns_spec_without_error(monkeypatch):
    calls = _install_predict(monkeypatch, [VALID_SPEC_JSON])

    spec, initial_error = synthesize_harness_spec(
        _candidate(), _triage(), _llm_cfg(), lm_override=object()
    )

    assert initial_error is None
    assert spec is not None
    assert spec.target_callable == "parse"
    assert len(calls) == 1


def test_invalid_first_output_triggers_one_shot_self_correction(monkeypatch):
    calls = _install_predict(monkeypatch, [INVALID_SPEC_JSON, VALID_SPEC_JSON])

    spec, initial_error = synthesize_harness_spec(
        _candidate(), _triage(), _llm_cfg(), lm_override=object()
    )

    assert len(calls) == 2
    assert initial_error is not None and initial_error != ""
    assert ("ConsumeDict" in initial_error) or ("invalid_fdp_method" in initial_error)
    assert spec is not None
    assert spec.target_callable == "parse"


def test_both_passes_invalid_raises_harness_synthesis_error(monkeypatch):
    calls = _install_predict(monkeypatch, [INVALID_SPEC_JSON, INVALID_SPEC_JSON])

    with pytest.raises(HarnessSynthesisError):
        synthesize_harness_spec(
            _candidate(), _triage(), _llm_cfg(), lm_override=object()
        )

    assert len(calls) == 2


def test_cost_budget_error_propagates_immediately(monkeypatch):
    boom = CostBudgetExceededError("budget hit")
    calls = _install_predict(monkeypatch, [boom])

    with pytest.raises(CostBudgetExceededError):
        synthesize_harness_spec(
            _candidate(), _triage(), _llm_cfg(), lm_override=object()
        )

    # Never swallowed: the error surfaced before any self-correction retry.
    assert len(calls) == 1