"""M4 offline pytest suite for the dspy-backed target router.

Covers heuristic triage of all six strategies, the use_llm=False
short-circuit, LLM triage with a mocked ``dspy.Predict``, clean fallback
on invalid LLM output, and immediate propagation of
``CostBudgetExceededError``.  No network access is performed.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from atheris_llm.cost_tracker import CostBudgetExceededError
from atheris_llm.system_config import StageLLMConfig
from atheris_llm.target_ingestion.dspy_target_router import (
    TargetTriageDecision,
    heuristic_triage,
    triage_target,
)
from atheris_llm.target_ingestion.target_discovery import TargetCandidate


def _candidate(
    code: str,
    *,
    name: str = "subject",
    entity_type: str = "function",
) -> TargetCandidate:
    """Build a fully-populated TargetCandidate around the given source."""
    return TargetCandidate(
        target_id="tgt-1",
        slug=name,
        entity_type=entity_type,
        name=name,
        file_path="pkg/mod.py",
        module_import="pkg.mod",
        source_root="src",
        signature=f"def {name}():",
        code=code,
        context_code="",
    )


def _config() -> StageLLMConfig:
    return StageLLMConfig(
        stage="target_triage",
        model="test-model",
        asked_model="test-model",
    )


# --------------------------------------------------------------------------
# 1. heuristic_triage classifies all six strategies
# --------------------------------------------------------------------------


def test_heuristic_async_coroutine():
    code = "async def fetch():\n    return 1\n"
    decision = heuristic_triage(_candidate(code, name="fetch"))
    assert isinstance(decision, TargetTriageDecision)
    assert decision.recommended_strategy == "async_coroutine"
    assert decision.is_async is True


def test_heuristic_mock_isolated_for_requests_get():
    code = "def fetch(url):\n    return requests.get(url).json()\n"
    decision = heuristic_triage(_candidate(code, name="fetch"))
    assert decision.recommended_strategy == "mock_isolated"
    assert decision.needs_mocking is True


def test_heuristic_file_io_sandbox_for_open():
    code = "def read(p):\n    with open(p) as fh:\n        return fh.read()\n"
    decision = heuristic_triage(_candidate(code, name="read"))
    assert decision.recommended_strategy == "file_io_sandbox"
    assert decision.needs_temp_files is True


def test_heuristic_file_io_sandbox_for_path():
    code = "def read(p):\n    return Path(p).read_text()\n"
    decision = heuristic_triage(_candidate(code, name="read"))
    assert decision.recommended_strategy == "file_io_sandbox"
    assert decision.needs_temp_files is True


def test_heuristic_custom_mutator_for_json():
    code = "def parse(payload):\n    return json.loads(payload)\n"
    decision = heuristic_triage(_candidate(code, name="parse"))
    assert decision.recommended_strategy == "custom_mutator"


def test_heuristic_stateful_class():
    code = (
        "class Widget:\n"
        "    def __init__(self):\n"
        "        self.x = 0\n"
        "    def bump(self):\n"
        "        self.x += 1\n"
        "    def reset(self):\n"
        "        self.x = 0\n"
    )
    decision = heuristic_triage(_candidate(code, name="Widget", entity_type="class"))
    assert decision.recommended_strategy == "stateful_class"


def test_heuristic_stateless_function_is_fuzzable():
    code = "def add(a, b):\n    return a + b\n"
    decision = heuristic_triage(_candidate(code, name="add"))
    assert decision.recommended_strategy == "stateless_function"
    assert decision.is_fuzzable is True


def test_heuristic_trivial_getter_is_not_fuzzable():
    # lloc == 2: a one-line getter with no fuzzable surface.
    code = "def get_x(self):\n    return self._x\n"
    decision = heuristic_triage(
        _candidate(code, name="get_x", entity_type="class")
    )
    assert decision.is_fuzzable is False
    assert decision.ineligibility_reason  # non-empty explanation


# --------------------------------------------------------------------------
# 2. triage_target(use_llm=False) never touches dspy
# --------------------------------------------------------------------------


def test_triage_target_use_llm_false_returns_heuristic_without_dspy(monkeypatch):
    def _boom(*args, **kwargs):
        raise AssertionError(
            "dspy.Predict must not be constructed when use_llm=False"
        )

    monkeypatch.setattr("dspy.Predict", _boom)
    cand = _candidate("def add(a, b):\n    return a + b\n", name="add")
    decision = triage_target(cand, _config(), use_llm=False)
    expected = heuristic_triage(cand)
    assert decision.recommended_strategy == expected.recommended_strategy
    assert decision.is_fuzzable == expected.is_fuzzable


# --------------------------------------------------------------------------
# 3. Mocked dspy.Predict with valid JSON output
# --------------------------------------------------------------------------

VALID_TRIAGE_JSON = (
    "```json\n"
    '{"is_fuzzable": true, "recommended_strategy": "custom_mutator", '
    '"risk_score": 8, "needs_mocking": false, "needs_temp_files": false, '
    '"is_async": false, "rationale": "parses input"}\n'
    "```"
)


class _FakePredictValid:
    """Stand-in for dspy.Predict returning fenced, valid triage JSON."""

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs

    def __call__(self, *args, **kwargs):
        return SimpleNamespace(triage_json=VALID_TRIAGE_JSON)


def test_triage_target_parses_valid_llm_output(monkeypatch):
    monkeypatch.setattr("dspy.Predict", _FakePredictValid)
    cand = _candidate(
        "def parse(payload):\n    return json.loads(payload)\n", name="parse"
    )
    decision = triage_target(
        cand, _config(), lm_override=object(), use_llm=True
    )
    assert isinstance(decision, TargetTriageDecision)
    assert decision.recommended_strategy == "custom_mutator"
    assert decision.risk_score == 8


# --------------------------------------------------------------------------
# 4. Invalid LLM output falls back cleanly to heuristic triage
# --------------------------------------------------------------------------


class _FakePredictInvalid:
    """Stand-in for dspy.Predict returning unparseable output."""

    def __init__(self, *args, **kwargs):
        pass

    def __call__(self, *args, **kwargs):
        return SimpleNamespace(triage_json="not json at all")


def test_triage_target_falls_back_on_invalid_llm_output(monkeypatch):
    monkeypatch.setattr("dspy.Predict", _FakePredictInvalid)
    cand = _candidate("def add(a, b):\n    return a + b\n", name="add")
    decision = triage_target(
        cand, _config(), lm_override=object(), use_llm=True
    )
    expected = heuristic_triage(cand)
    assert decision.recommended_strategy == expected.recommended_strategy
    assert decision.is_fuzzable == expected.is_fuzzable


# --------------------------------------------------------------------------
# 5. CostBudgetExceededError propagates immediately (never swallowed)
# --------------------------------------------------------------------------


class _FakePredictBudget:
    """Stand-in for dspy.Predict that blows the cost budget."""

    def __init__(self, *args, **kwargs):
        pass

    def __call__(self, *args, **kwargs):
        raise CostBudgetExceededError("offline cost budget exhausted")


def test_triage_target_propagates_cost_budget_error(monkeypatch):
    monkeypatch.setattr("dspy.Predict", _FakePredictBudget)
    cand = _candidate("def add(a, b):\n    return a + b\n", name="add")
    with pytest.raises(CostBudgetExceededError):
        triage_target(cand, _config(), lm_override=object(), use_llm=True)