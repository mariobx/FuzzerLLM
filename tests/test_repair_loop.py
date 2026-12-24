"""Tests for the Stage 5 self-healing repair loop.

The LLM repair call (:func:`repair_harness_spec`) is mocked at the
``fuzzer_llm.verification_engine.repair_loop`` module boundary, while
harness emission, the regression audit and the atheris preflight run for
real against the current interpreter (``python_executable=sys.executable``).

All fixture objects (``TargetCandidate``, ``StageLLMConfig``,
``AtherisHarnessSpec``) are REAL validated Pydantic instances -- no
``model_construct``, no skips, no ``assert True``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.system_config import StageLLMConfig
from fuzzer_llm.target_ingestion.target_discovery import TargetCandidate
from fuzzer_llm.verification_engine import repair_loop
from fuzzer_llm.verification_engine.repair_loop import run_self_healing_repair_loop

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
              *, max_repairs: int = 4):
    return run_self_healing_repair_loop(
        spec,
        candidate,
        harness_dir,
        _make_config(),
        kb=_StubKnowledgeBase(),
        max_repairs=max_repairs,
        lm_override=object(),
    )


def test_broken_harness_repaired_on_attempt_two(tmp_path, monkeypatch):
    """Invalid harness is repaired statically by attempt 2 and reports CLEAN."""
    candidate = _make_target(tmp_path)

    spec_broken = _make_spec("fdp = atheris.FuzzedDataProvider(data)\ndemo.add(fdp.NonExistent(), 1)")
    spec_variant = _make_spec("fdp = atheris.FuzzedDataProvider(data)\ndemo.add(fdp.NonExistent(), 2)")
    spec_fixed = _make_spec(FIXED_BODY)

    repair, calls = _scripted_repair([spec_variant, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_broken,
        candidate,
        tmp_path / "bundles",
        max_repairs=4,
    )

    assert len(calls) == 2
    assert len(result.attempts) == 2
    assert result.final_status == "CLEAN"
    assert result.cycles_detected == 0
    assert result.regression_rejections == 1


def test_cycle_detection_flags_repeated_canonical_hash(tmp_path, monkeypatch):
    """A -> B -> A oscillation trips cycle detection and floors temperature."""
    candidate = _make_target(tmp_path)

    spec_a = _make_spec("def helper(:\n    pass")
    spec_b = _make_spec("x = (1 +")
    spec_fixed = _make_spec(FIXED_BODY)

    repair, calls = _scripted_repair([spec_b, spec_a, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_a,
        candidate,
        tmp_path / "bundles",
        max_repairs=5,
    )

    assert result.cycles_detected >= 1
    assert len(calls) == 3
    kwargs = calls[2]["kwargs"]
    assert kwargs["cycle_detected"] is True
    assert kwargs["temperature_override"] is not None
    assert kwargs["temperature_override"] >= 0.5
    assert result.attempts[1].cycle_detected is True
    assert result.final_status == "CLEAN"


def test_regression_guard_blocks_patch_dropping_fdp(tmp_path, monkeypatch):
    """A candidate that removes fdp calls is rejected and its violations fed back."""
    candidate = _make_target(tmp_path)

    spec_baseline = _make_spec("fdp = atheris.FuzzedDataProvider(data)\ndemo.add(fdp.NonExistent(), 1)")
    spec_no_fdp = _make_spec(NO_FDP_BODY)
    spec_fixed = _make_spec(FIXED_BODY)

    repair, _calls = _scripted_repair([spec_no_fdp, spec_fixed])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        spec_baseline,
        candidate,
        tmp_path / "bundles",
        max_repairs=4,
    )

    assert result.regression_rejections >= 1
    first = result.attempts[0]
    assert first.regression_rejected is True
    assert len(first.regression_violations) >= 1
    assert result.final_status == "CLEAN"


def test_clean_spec_halts_loop_without_repair_calls(tmp_path, monkeypatch):
    """A statically CLEAN harness halts on attempt 1 with zero repair calls."""
    candidate = _make_target(tmp_path)
    repair, calls = _scripted_repair([])
    monkeypatch.setattr(repair_loop, "repair_harness_spec", repair)

    result = _run_loop(
        _make_spec(FIXED_BODY),
        candidate,
        tmp_path / "bundles",
        max_repairs=4,
    )

    assert result.final_status == "CLEAN"
    assert len(calls) == 0
    assert result.attempts == []
    assert result.cycles_detected == 0
    assert result.regression_rejections == 0