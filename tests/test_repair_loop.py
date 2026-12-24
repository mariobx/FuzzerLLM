"""Tests for the Stage 5 self-healing repair loop.

The LLM repair call (:func:`repair_harness_spec`) is mocked at the
``atheris_llm.verification_engine.repair_loop`` module boundary, while
harness emission, the regression audit and the atheris preflight run for
real against the current interpreter (``python_executable=sys.executable``).

All fixture objects (``TargetCandidate``, ``StageLLMConfig``,
``AtherisHarnessSpec``) are REAL validated Pydantic instances -- no
``model_construct``, no skips, no ``assert True``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.system_config import StageLLMConfig
from atheris_llm.target_ingestion.target_discovery import TargetCandidate
from atheris_llm.verification_engine import repair_loop
from atheris_llm.verification_engine.repair_loop import run_self_healing_repair_loop

TARGET_SOURCE = "def add(a: int, b: int) -> int:\n    return a + b\n"

# Harness invoking ``add`` with one argument -> real TypeError (wrong arg count).
BROKEN_BODY = (
    "fdp = atheris.FuzzedDataProvider(data)\n"
    "value = fdp.ConsumeIntInRange(0, 100)\n"
    "add(value)\n"
)

# Still broken (TypeError) with a different body, so canonical_hash() differs.
BROKEN_VARIANT_BODY = (
    "fdp = atheris.FuzzedDataProvider(data)\n"
    "value = fdp.ConsumeInt(4)\n"
    "add(value)\n"
)

# Drops every fdp call -> must be blocked by the regression guard.
NO_FDP_BODY = "add(len(data), len(data))\n"

# Correct-arity harness that keeps the fdp-driven fuzzing invariants; runs
# CLEAN under real atheris.
FIXED_BODY = (
    "fdp = atheris.FuzzedDataProvider(data)\n"
    "a = fdp.ConsumeIntInRange(-100, 100)\n"
    "b = fdp.ConsumeIntInRange(-100, 100)\n"
    "out = add(a, b)\n"
    "assert isinstance(out, int)\n"
)


def _make_target(tmp_path: Path, *, source: str = TARGET_SOURCE) -> TargetCandidate:
    """Build a REAL validated TargetCandidate backed by a written target file."""
    target_file = tmp_path / "demo.py"
    target_file.write_text(source, encoding="utf-8")
    return TargetCandidate(
        target_id="demo:add",
        slug="demo_add",
        entity_type="function",
        name="add",
        file_path=str(target_file),
        module_import="demo",
        source_root=str(tmp_path),
        signature="def add(a: int, b: int) -> int:",
        code=source,
        context_code=source,
    )


def _make_config() -> StageLLMConfig:
    """REAL validated StageLLMConfig for the repair stage."""
    return StageLLMConfig(stage="repair", model="test-model", asked_model="test-model")


def _make_spec(body: str, *, invariants: list[str] | None = None) -> AtherisHarnessSpec:
    """REAL validated AtherisHarnessSpec carrying ``body`` as TestOneInput body."""
    return AtherisHarnessSpec(
        target_id="demo:add",
        target_import_module="demo",
        target_callable="add",
        strategy="stateless_function",
        helper_code="",
        test_one_input_body=body,
        invariants=invariants if invariants is not None else ["add returns int"],
        expected_exceptions=[],
    )


class _StubKnowledgeBase:
    """KB stand-in: no retrieval side effects, empty context for the repair call."""

    def search(self, query: str, top_k: int = 3) -> list:
        return []

    def format_context(self, results: list) -> str:
        return ""


def _scripted_repair(queue: list) -> tuple:
    """Return (fake repair_harness_spec, recorded calls) draining ``queue``."""
    calls: list[dict[str, Any]] = []

    def _repair(*args: Any, **kwargs: Any) -> Any:
        calls.append({"args": args, "kwargs": kwargs})
        if not queue:
            raise AssertionError("unexpected extra repair_harness_spec call")
        return queue.pop(0)

    return _repair, calls


def _run_loop(spec: AtherisHarnessSpec, candidate: TargetCandidate, harness_dir: Path,
              *, max_attempts: int = 4):
    return run_self_healing_repair_loop(
        spec,
        candidate,
        harness_dir,
        _make_config(),
        kb=_StubKnowledgeBase(),
        max_attempts=max_attempts,
        preflight_runs=20,
        preflight_timeout=30,
        lm_override=object(),
        python_executable=sys.executable,
    )


def test_broken_harness_repaired_on_attempt_two(tmp_path, monkeypatch):
    """TypeError harness is fixed by attempt 2; real atheris reports CLEAN."""
    candidate = _make_target(tmp_path)

    spec_broken = _make_spec(BROKEN_BODY)
    spec_variant = _make_spec(BROKEN_VARIANT_BODY)
    spec_fixed = _make_spec(FIXED_BODY)

    repair, calls = _scripted_repair([spec_variant, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_broken,
        candidate,
        tmp_path / "bundles",
        max_attempts=3,
    )

    # Attempt 1 returned another broken spec, attempt 2 returned the fix.
    assert len(calls) == 2
    assert len(result.attempts) == 2
    # Real atheris executed the repaired harness and found nothing.
    assert result.final_preflight.classification == "CLEAN"
    assert result.final_preflight.passed is True
    assert result.cycles_detected == 0
    assert result.regression_rejections == 0


def test_cycle_detection_flags_repeated_canonical_hash(tmp_path, monkeypatch):
    """A -> B -> A oscillation trips cycle detection and floors temperature."""
    candidate = _make_target(tmp_path)

    spec_a = _make_spec(BROKEN_BODY)
    spec_b = _make_spec(BROKEN_VARIANT_BODY)
    spec_fixed = _make_spec(FIXED_BODY)

    # attempt1 -> B (new hash), attempt2 -> A again (hash seen: cycle!),
    # attempt3 -> fixed (flagged with cycle_detected=True, temp floored).
    repair, calls = _scripted_repair([spec_b, spec_a, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_a,
        candidate,
        tmp_path / "bundles",
        max_attempts=4,
    )

    # The second repair call re-proposed spec A, whose canonical_hash was seen.
    assert result.cycles_detected >= 1
    assert len(calls) == 3
    kwargs = calls[2]["kwargs"]
    assert kwargs["cycle_detected"] is True
    assert kwargs["temperature_override"] is not None
    assert kwargs["temperature_override"] >= 0.5
    # The attempt that proposed the repeated spec is itself flagged.
    assert result.attempts[1].cycle_detected is True
    # The loop still converges on the fixed harness.
    assert result.final_preflight.classification == "CLEAN"


def test_regression_guard_blocks_patch_dropping_fdp(tmp_path, monkeypatch):
    """A candidate that removes fdp calls is rejected and its violations fed back."""
    candidate = _make_target(tmp_path)

    spec_baseline = _make_spec(BROKEN_BODY)
    spec_no_fdp = _make_spec(NO_FDP_BODY)
    spec_fixed = _make_spec(FIXED_BODY)

    repair, calls = _scripted_repair([spec_no_fdp, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_baseline,
        candidate,
        tmp_path / "bundles",
        max_attempts=4,
    )

    assert result.regression_rejections >= 1
    first = result.attempts[0]
    assert first.regression_rejected is True
    assert first.classification == "REGRESSION_REJECTED"
    assert len(first.regression_violations) >= 1

    # The violation diagnostic from the rejected candidate is appended to the
    # diagnostic handed to the next repair call (positional arg 2).
    second_diagnostic = calls[1]["args"][2]
    violations = list(first.regression_violations)
    assert any(v in second_diagnostic for v in violations)
    assert "fdp" in second_diagnostic

    # After the rejection the loop still lands on a CLEAN harness.
    assert len(calls) == 2
    assert result.final_preflight.classification == "CLEAN"


def test_target_bug_halts_loop_without_repair_calls(tmp_path, monkeypatch):
    """A real ZeroDivisionError target classifies TARGET_BUG and halts at once."""
    buggy_source = "def add(a: int, b: int) -> int:\n    return a // (a - a)\n"
    candidate = _make_target(tmp_path, source=buggy_source)

    # Real preflight: add(a, b) divides by (a - a) == 0 inside the target
    # frame, so classify_traceback must report TARGET_BUG.
    repair, calls = _scripted_repair([])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        _make_spec(FIXED_BODY),
        candidate,
        tmp_path / "bundles",
        max_attempts=4,
    )

    assert result.final_preflight.classification == "TARGET_BUG"
    assert len(calls) == 0
    assert result.attempts == []
    assert result.cycles_detected == 0
    assert result.regression_rejections == 0