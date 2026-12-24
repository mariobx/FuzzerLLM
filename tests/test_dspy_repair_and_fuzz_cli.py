"""Tests for DSPy harness repair, trajectory export tiers, fuzz CLI, and synthesis retries."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli import fuzz_cmd
from fuzzer_llm.cli.app import app
from fuzzer_llm.cost_tracker import CostBudgetExceededError, PipelineCostTracker
from fuzzer_llm.harness_synthesis.dspy_harness_synthesizer import synthesize_harness_spec
from fuzzer_llm.intermediate_representation.harness_ast_validator import ASTValidationResult
from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.main_pipeline_orchestrator import TargetExecutionSummary
from fuzzer_llm.system_config import StageLLMConfig
from fuzzer_llm.target_ingestion.dspy_target_router import TargetTriageDecision
from fuzzer_llm.target_ingestion.target_discovery import TargetCandidate
from fuzzer_llm.verification_engine import dspy_harness_repair
from fuzzer_llm.verification_engine.dspy_harness_repair import repair_harness_spec
from fuzzer_llm.verification_engine.repair_loop import RepairLoopResult
from fuzzer_llm.verification_engine.trajectory_exporter import write_trajectory_bundle

CLI_ENV = {"COLUMNS": "200", "NO_COLOR": "1"}

VALID_SPEC_JSON = json.dumps(
    {
        "target_id": "m:f",
        "strategy": "stateless_function",
        "target_import_module": "m",
        "target_callable": "f",
        "test_one_input_body": "out = f(fdp.ConsumeBytes(4))",
        "invariants": ["returns bytes"],
    }
)

INVALID_BODY_SPEC_JSON = json.dumps(
    {
        "target_id": "m:f",
        "strategy": "stateless_function",
        "target_import_module": "m",
        "target_callable": "f",
        "test_one_input_body": "out = f(fdp.ConsumeDict())",
        "invariants": ["returns bytes"],
    }
)


def make_candidate() -> TargetCandidate:
    return TargetCandidate(
        target_id="m:f",
        slug="m_f",
        entity_type="function",
        name="f",
        file_path="m.py",
        module_import="m",
        source_root=".",
        signature="def f(x):",
        code="def f(x): return x",
        context_code="",
    )


def make_triage() -> TargetTriageDecision:
    return TargetTriageDecision(
        is_fuzzable=True,
        recommended_strategy="stateless_function",
        rationale="ok",
    )


def make_llm_cfg() -> StageLLMConfig:
    return StageLLMConfig(
        stage="repair",
        model="local/test",
        asked_model="local/test",
        temperature=0.1,
    )


def make_spec() -> AtherisHarnessSpec:
    return AtherisHarnessSpec(
        target_id="m:f",
        strategy="stateless_function",
        target_import_module="m",
        target_callable="f",
        test_one_input_body="out = f(fdp.ConsumeBytes(4))",
        invariants=["returns bytes"],
    )


class FakeConfig:
    """Stand-in for SYSTEM_CONFIG that records build_dspy_lm calls."""

    def __init__(self) -> None:
        self.calls: list = []

    def build_dspy_lm(self, cfg):
        self.calls.append(cfg)
        return SimpleNamespace(model=cfg.model, history=[])


def _predict_factory(queue: list, calls: list | None = None):
    """Build a ``dspy.Predict`` replacement popping queued responses in order."""

    def factory(*args, **kwargs):
        response = queue.pop(0)

        class _Predict:
            def __call__(self, *call_args, **call_kwargs):
                if calls is not None:
                    calls.append(call_kwargs)
                if isinstance(response, BaseException):
                    raise response
                return SimpleNamespace(
                    json=response,
                    completion=response,
                    outputs=response,
                    repaired_spec_json=response,
                    spec_json=response,
                )

        return _Predict()

    return factory


def _unpack(result):
    """Normalize a (spec, error) or bare-spec return into a tuple."""
    if isinstance(result, tuple):
        return result[0], (result[1] if len(result) > 1 else None)
    return result, None


def _fake_pipeline_factory(calls: list):
    def fake_pipeline(*args, **kwargs):
        calls.append((args, kwargs))
        return TargetExecutionSummary(
            target_id="m:f", slug="m_f", status="completed", static_status="CLEAN"
        )

    return fake_pipeline


def _write_src(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "m.py").write_text("def f(x):\n    return x\n")
    return src


def test_repair_happy_path_records_cost(monkeypatch):
    monkeypatch.setattr("dspy.Predict", _predict_factory([VALID_SPEC_JSON]))
    lm_override = SimpleNamespace(
        model="local/test",
        history=[{"usage": {"prompt_tokens": 12, "completion_tokens": 5}}],
    )
    tracker = PipelineCostTracker()
    spec_out = repair_harness_spec(
        make_spec(),
        make_candidate(),
        "diagnostic",
        "",
        [],
        make_llm_cfg(),
        cost_tracker=tracker,
        lm_override=lm_override,
    )
    assert spec_out.target_id == "m:f"
    assert tracker.get_target_summary()["total_tokens"] == 17


def test_repair_cycle_detected_floors_temp_and_warns(monkeypatch):
    cfg = FakeConfig()
    monkeypatch.setattr(dspy_harness_repair, "SYSTEM_CONFIG", cfg)
    calls: list = []
    monkeypatch.setattr(
        "dspy.Predict", _predict_factory([VALID_SPEC_JSON], calls)
    )
    repair_harness_spec(
        make_spec(),
        make_candidate(),
        "diagnostic",
        "",
        [],
        make_llm_cfg(),
        cycle_detected=True,
    )
    assert cfg.calls, "build_dspy_lm was not called"
    assert cfg.calls[0].temperature >= 0.5
    assert "oscillation cycle" in str(calls[0]["stage_instructions"]).lower()


def test_repair_invalid_json_raises(monkeypatch):
    monkeypatch.setattr(dspy_harness_repair, "SYSTEM_CONFIG", FakeConfig())
    monkeypatch.setattr("dspy.Predict", _predict_factory(["not json"]))
    with pytest.raises(ValueError, match="not valid JSON"):
        repair_harness_spec(
            make_spec(), make_candidate(), "diagnostic", "", [], make_llm_cfg()
        )


def test_repair_schema_invalid_json_raises(monkeypatch):
    monkeypatch.setattr(dspy_harness_repair, "SYSTEM_CONFIG", FakeConfig())
    monkeypatch.setattr("dspy.Predict", _predict_factory(["{}"]))
    with pytest.raises(ValueError, match="schema validation"):
        repair_harness_spec(
            make_spec(), make_candidate(), "diagnostic", "", [], make_llm_cfg()
        )


def test_repair_cost_budget_exceeded_propagates(monkeypatch):
    monkeypatch.setattr(dspy_harness_repair, "SYSTEM_CONFIG", FakeConfig())
    monkeypatch.setattr(
        "dspy.Predict", _predict_factory([CostBudgetExceededError("limit")])
    )
    with pytest.raises(CostBudgetExceededError):
        repair_harness_spec(
            make_spec(), make_candidate(), "diagnostic", "", [], make_llm_cfg()
        )


def test_trajectory_bronze_when_no_repair(tmp_path):
    bundle_path = write_trajectory_bundle(
        tmp_path,
        make_candidate(),
        make_triage(),
        make_spec(),
        ASTValidationResult(is_valid=True, calls_target=False, fdp_calls=["fdp.ConsumeBytes"]),
        None,
        {"cost_usd": 0.0},
        1.5,
    )
    data = json.loads(Path(bundle_path).read_text())
    assert data["quality_tier"] == "REJECTED"
    assert "static_status" in data
    assert "tier_reasons" in data


def test_trajectory_gold_when_all_green(tmp_path):
    from fuzzer_llm.intermediate_representation.harness_spec import SeedInputSpec

    spec = make_spec().model_copy(
        update={"seed_inputs": [SeedInputSpec(name="s1", content_utf8="hi")]}
    )
    repair = RepairLoopResult(final_spec=spec, final_status="CLEAN")
    bundle_path = write_trajectory_bundle(
        tmp_path,
        make_candidate(),
        make_triage(),
        spec,
        ASTValidationResult(
            is_valid=True, calls_target=True, has_assertions=True, fdp_calls=["fdp.ConsumeBytes"]
        ),
        repair,
        {"cost_usd": 0.0},
        1.5,
    )
    data = json.loads(Path(bundle_path).read_text())
    assert data["quality_tier"] == "GOLD"
    assert "static_status" in data
    assert "tier_reasons" in data


def test_cli_fuzz_happy_path(tmp_path, monkeypatch):
    src = _write_src(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    calls: list = []
    monkeypatch.setattr(fuzz_cmd, "run_target_pipeline", _fake_pipeline_factory(calls))
    result = CliRunner().invoke(
        app,
        [
            "fuzz",
            "--src-dir",
            str(src),
            "--output-dir",
            str(out),
            "--model",
            "local/test-model",
            "--heuristic-triage",
            "--no-visualize",
            "--limit",
            "1",
        ],
        env={"COLUMNS": "200", "NO_COLOR": "1"},
    )
    assert result.exit_code == 0
    assert "run complete" in result.output
    assert (out / ".last_run").exists()
    manifests = list(out.glob("run_*/run_manifest.json"))
    assert len(manifests) == 1


def test_cli_fuzz_missing_model_exit2(tmp_path, monkeypatch):
    src = _write_src(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    monkeypatch.delenv("ATHERIS_LLM_MODEL", raising=False)
    result = CliRunner().invoke(
        app,
        [
            "fuzz",
            "--src-dir",
            str(src),
            "--output-dir",
            str(out),
            "--heuristic-triage",
            "--no-visualize",
        ],
        env=CLI_ENV,
    )
    assert result.exit_code == 2


def test_cli_fuzz_resume(tmp_path, monkeypatch):
    src = _write_src(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    run_dir = out / "run_2026-01-01_00-00-00"
    run_dir.mkdir(parents=True)
    (run_dir / "run_manifest.json").write_text(
        json.dumps({"started_at": "2026-01-01T00:00:00"})
    )
    calls: list = []
    monkeypatch.setattr(fuzz_cmd, "run_target_pipeline", _fake_pipeline_factory(calls))
    result = CliRunner().invoke(
        app,
        [
            "fuzz",
            "--src-dir",
            str(src),
            "--output-dir",
            str(out),
            "-r",
            str(run_dir),
            "--model",
            "local/test-model",
            "--heuristic-triage",
            "--no-visualize",
        ],
        env=CLI_ENV,
    )
    assert result.exit_code == 0
    assert "resuming run" in result.output


def test_cli_fuzz_cost_budget_exit1(tmp_path, monkeypatch):
    src = _write_src(tmp_path)
    out = tmp_path / "out"
    out.mkdir()

    def fake_pipeline_raises(*args, **kwargs):
        raise CostBudgetExceededError("cap hit")

    monkeypatch.setattr(fuzz_cmd, "run_target_pipeline", fake_pipeline_raises)
    result = CliRunner().invoke(
        app,
        [
            "fuzz",
            "--src-dir",
            str(src),
            "--output-dir",
            str(out),
            "--model",
            "local/test-model",
            "--heuristic-triage",
            "--no-visualize",
        ],
        env=CLI_ENV,
    )
    assert result.exit_code == 1
    assert "cost budget exceeded" in result.output.lower()


def test_cli_fuzz_resume_missing_dir_exit2(tmp_path, monkeypatch):
    src = _write_src(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    result = CliRunner().invoke(
        app,
        [
            "fuzz",
            "--src-dir",
            str(src),
            "--output-dir",
            str(out),
            "-r",
            str(tmp_path / "nope"),
            "--model",
            "local/test-model",
            "--heuristic-triage",
            "--no-visualize",
        ],
        env=CLI_ENV,
    )
    assert result.exit_code == 2


def test_synthesize_retries_on_invalid_body(monkeypatch):
    queue = [INVALID_BODY_SPEC_JSON, VALID_SPEC_JSON]
    monkeypatch.setattr("dspy.Predict", _predict_factory(queue))
    result = synthesize_harness_spec(
        make_candidate(), make_triage(), make_llm_cfg(), lm_override=object()
    )
    spec_out, err = _unpack(result)
    assert spec_out.target_id == "m:f"
    assert "ConsumeDict" in (err or "")