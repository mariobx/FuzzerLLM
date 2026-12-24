"""Offline pytest suite for M1: config routing, cost tracking, prompts, CSV metrics.

Covers SystemEnvironmentConfig provider routing (incl. --api-base overrides), stage-config
precedence, get_llm_kwargs / build_dspy_lm construction, parse_llm_json, load_prompt
hot-reload + fallback, PipelineCostTracker budgets, RunMetricsCSVLogger persistence,
and prompts/*.md sanity checks. No test performs network I/O.
"""

from __future__ import annotations

from pathlib import Path

import dspy
import pytest
from pydantic import BaseModel

from fuzzer_llm.cost_tracker import CostBudgetExceededError, PipelineCostTracker
from fuzzer_llm.logging_config import RunMetricsCSVLogger
from fuzzer_llm.prompt_loader import (
    _FALLBACK_PROMPTS,
    build_schema_system_prompt,
    load_prompt,
    parse_llm_json,
)
from fuzzer_llm.system_config import SystemEnvironmentConfig

PROMPTS_DIR = Path(__file__).resolve().parents[1] / "prompts"

# M5 will own VALID_FDP_METHODS in harness_ast_validator; inline the verified
# 21-member set (MILESTONES.md Section 4.2) until then.
EXPECTED_FDP_METHODS = frozenset(
    {
        "ConsumeBool",
        "ConsumeBytes",
        "ConsumeFloat",
        "ConsumeFloatInRange",
        "ConsumeFloatList",
        "ConsumeFloatListInRange",
        "ConsumeInt",
        "ConsumeIntInRange",
        "ConsumeIntList",
        "ConsumeIntListInRange",
        "ConsumeProbability",
        "ConsumeProbabilityList",
        "ConsumeRegularFloat",
        "ConsumeRegularFloatList",
        "ConsumeString",
        "ConsumeUInt",
        "ConsumeUnicode",
        "ConsumeUnicodeNoSurrogates",
        "PickValueInList",
        "buffer",
        "remaining_bytes",
    }
)


@pytest.fixture()
def cfg() -> SystemEnvironmentConfig:
    return SystemEnvironmentConfig()


# ---------------------------------------------------------------------------
# 1. Provider routing via resolve_stage_llm_config
# ---------------------------------------------------------------------------


class TestSystemEnvironmentConfigRouting:
    def test_local_prefix_routes_via_fuzzer_llm_api_base(self, cfg):
        out = cfg.resolve_stage_llm_config("router", model="local/test-model")
        assert out.model == "openai/test-model"
        assert out.asked_model == "local/test-model"
        assert out.api_base == cfg.fuzzer_llm_api_base
        assert out.api_key == cfg.fuzzer_llm_api_key
        assert out.is_local is True

    def test_openai_compat_prefix_respects_api_base_override(self):
        c = SystemEnvironmentConfig(
            local_api_base="http://127.0.0.1:8080/v1",
            local_api_key="local-test-val",
        )
        out = c.resolve_stage_llm_config("router", model="openai-compat/qwen-coder")
        assert out.model == "openai/qwen-coder"
        assert out.api_base == "http://127.0.0.1:8080/v1"
        assert out.api_key == "local-test-val"
        assert out.is_local is True

    def test_explicit_api_base_routes_custom_namespace(self, cfg):
        out = cfg.resolve_stage_llm_config(
            "router", model="vllm/my-model", api_base="http://127.0.0.1:9000/v1"
        )
        assert out.model == "openai/vllm/my-model"
        assert out.api_base == "http://127.0.0.1:9000/v1"
        assert out.is_local is True

    def test_explicit_api_base_falls_back_to_default_local_key(self, cfg):
        out = cfg.resolve_stage_llm_config(
            "router", model="local/my-model", api_base="http://127.0.0.1:9000/v1"
        )
        assert out.api_key == cfg.fuzzer_llm_api_key

    def test_remote_openai_compat_url_marks_not_local(self, cfg):
        out = cfg.resolve_stage_llm_config(
            "router", model="openai-compat/model", api_base="https://api.example.com/v1"
        )
        assert out.is_local is False

    def test_ollama_prefix(self, cfg):
        out = cfg.resolve_stage_llm_config("router", model="ollama/llama3")
        assert out.model == "ollama_chat/llama3"
        assert out.api_base == cfg.ollama_api_base
        assert out.api_key is None
        assert out.is_local is True

    def test_nous_prefix(self, cfg):
        out = cfg.resolve_stage_llm_config("synthesize", model="nous/hermes")
        assert out.model == "openai/hermes"
        assert out.api_base == cfg.nous_api_base
        assert out.is_local is False

    def test_openai_prefix(self):
        c = SystemEnvironmentConfig(openai_api_key="openai-test-val")
        out = c.resolve_stage_llm_config("router", model="openai/gpt-4o")
        assert out.model == "openai/gpt-4o"
        assert out.api_base is None
        assert out.api_key == "openai-test-val"
        assert out.is_local is False

    def test_anthropic_and_gemini_prefixes(self):
        c = SystemEnvironmentConfig(anthropic_api_key="anthropic-test-val", gemini_api_key="g-key")
        assert c.resolve_stage_llm_config("router", model="anthropic/claude").model == "anthropic/claude"
        assert c.resolve_stage_llm_config("router", model="gemini/gemini-2").model == "gemini/gemini-2"

    def test_unprefixed_model_passes_through(self, cfg):
        out = cfg.resolve_stage_llm_config("router", model="llama3")
        assert out.model == "llama3"
        assert out.api_base is None
        assert out.api_key is None
        assert out.is_local is False


# ---------------------------------------------------------------------------
# 2. Precedence: model > global_model > fuzzer_llm_model; stage defaults
# ---------------------------------------------------------------------------


class TestStageConfigPrecedence:
    def test_per_stage_model_wins_over_global(self, cfg):
        out = cfg.resolve_stage_llm_config(
            "synthesize",
            model="openai/stage-wins",
            global_model="openai/global-loses",
        )
        assert out.asked_model == "openai/stage-wins"
        assert out.model == "openai/stage-wins"

    def test_global_model_wins_over_env(self):
        c = SystemEnvironmentConfig(fuzzer_llm_model="local/from-env")
        out = c.resolve_stage_llm_config("synthesize", global_model="openai/global-wins")
        assert out.asked_model == "openai/global-wins"

    def test_env_model_used_when_nothing_else(self):
        c = SystemEnvironmentConfig(fuzzer_llm_model="local/from-env")
        out = c.resolve_stage_llm_config("synthesize")
        assert out.asked_model == "local/from-env"
        assert out.model == "openai/from-env"

    def test_raises_when_no_model_configured(self):
        with pytest.raises(ValueError):
            SystemEnvironmentConfig().resolve_stage_llm_config("synthesize")

    def test_stage_defaults_and_overrides(self, cfg):
        out = cfg.resolve_stage_llm_config(
            "router",
            model="local/x",
            max_tokens=123,
            timeout=42,
            temperature=0.9,
        )
        assert (out.max_tokens, out.timeout, out.temperature) == (123, 42, 0.9)
        defaults = cfg.resolve_stage_llm_config("router", model="local/x")
        assert defaults.timeout == 300
        assert defaults.temperature == 0.0
        synth = cfg.resolve_stage_llm_config("synthesize", model="local/x")
        assert (synth.timeout, synth.temperature) == (600, 0.1)


# ---------------------------------------------------------------------------
# 3. get_llm_kwargs never includes response_format
# ---------------------------------------------------------------------------


class TestGetLlmKwargs:
    def test_local_config_has_no_response_format(self, cfg):
        out = cfg.resolve_stage_llm_config("router", model="local/test-model")
        kwargs = cfg.get_llm_kwargs(out)
        assert "response_format" not in kwargs
        assert kwargs["model"] == "openai/test-model"
        assert kwargs["api_base"] == cfg.fuzzer_llm_api_base
        assert kwargs["max_tokens"] == 6144

    def test_remote_config_without_keys_omits_them(self):
        c = SystemEnvironmentConfig(openai_api_key=None)
        out = c.resolve_stage_llm_config("router", model="openai/gpt-4o")
        kwargs = c.get_llm_kwargs(out)
        assert "response_format" not in kwargs
        assert "api_base" not in kwargs
        assert "api_key" not in kwargs
        assert kwargs["timeout"] == 300
        assert kwargs["temperature"] == 0.0


# ---------------------------------------------------------------------------
# 4. build_dspy_lm: offline construction with cache disabled
# ---------------------------------------------------------------------------


class TestBuildDspyLm:
    def test_builds_dspy_lm_with_cache_disabled(self, cfg):
        out = cfg.resolve_stage_llm_config("router", model="local/test-model")
        lm = cfg.build_dspy_lm(out)
        assert isinstance(lm, dspy.LM)
        assert lm.cache is False


# ---------------------------------------------------------------------------
# 5. parse_llm_json: seven representative cases
# ---------------------------------------------------------------------------


class TestParseLlmJson:
    def test_strips_think_block_and_code_fences(self):
        raw = "< think>reasoning here< /think>\n```json\n{\"a\": 1}\n```"
        assert parse_llm_json(raw) == {"a": 1}

    def test_unclosed_think_block_without_json_raises(self):
        with pytest.raises(ValueError):
            parse_llm_json("< think>no json at all")

    def test_trailing_prose_is_tolerated(self):
        assert parse_llm_json('{"a": 2} trailing text') == {"a": 2}

    def test_malformed_json_is_repaired(self):
        assert parse_llm_json("{a: 3,}") == {"a": 3}

    def test_deeply_nested_input_raises_value_error_not_recursion_error(self):
        raw = "{" * 5000
        try:
            parse_llm_json(raw)
        except ValueError:
            pass
        except RecursionError:  # pragma: no cover - anti-regression guard
            pytest.fail("parse_llm_json raised RecursionError on deep nesting")

    def test_single_element_list_of_dict_is_unwrapped(self):
        assert parse_llm_json('[{"ok": true}]') == {"ok": True}

    def test_empty_string_raises(self):
        with pytest.raises(ValueError):
            parse_llm_json("")


# ---------------------------------------------------------------------------
# 6. load_prompt: hot-reload, fallback, unknown filename; build_schema_system_prompt
# ---------------------------------------------------------------------------


class TestLoadPrompt:
    def test_hot_reloads_modified_contents(self, tmp_path):
        target = tmp_path / "01_target_triage.md"
        target.write_text("first version", encoding="utf-8")
        assert load_prompt("01_target_triage.md", prompts_dir=tmp_path) == "first version"
        target.write_text("second version", encoding="utf-8")
        assert load_prompt("01_target_triage.md", prompts_dir=tmp_path) == "second version"

    def test_falls_back_to_builtin_when_file_missing(self, tmp_path):
        name = "02_harness_synthesis.md"
        loaded = load_prompt(name, prompts_dir=tmp_path)
        assert loaded == _FALLBACK_PROMPTS[name]
        assert _FALLBACK_PROMPTS[name]  # fallback table is non-empty

    def test_unknown_filename_raises_file_not_found(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_prompt("does_not_exist.md", prompts_dir=tmp_path)

    def test_build_schema_system_prompt_embeds_schema(self, tmp_path):
        class TinyModel(BaseModel):
            target_name: str
            confidence: float

        prompt = build_schema_system_prompt(
            "03_schema_self_correction.md",
            TinyModel,
            prompts_dir=tmp_path,
        )
        assert prompt.startswith(_FALLBACK_PROMPTS["03_schema_self_correction.md"])
        assert '"target_name"' in prompt
        assert '"confidence"' in prompt
        assert "Return ONLY a single valid JSON object" in prompt


# ---------------------------------------------------------------------------
# 7. PipelineCostTracker: local $0, target/batch budgets, reset semantics
# ---------------------------------------------------------------------------


class TestPipelineCostTracker:
    @pytest.mark.parametrize(
        "prefix",
        ["local/", "openai-compat/", "ollama/", "ollama_chat/"],
    )
    def test_local_models_cost_zero_even_with_explicit_cost(self, prefix):
        tracker = PipelineCostTracker()
        tracker.record_llm_call(
            None,
            model_name=f"{prefix}some-model",
            stage="synthesize",
            prompt_tokens=120,
            completion_tokens=30,
            cost_usd=5.0,
        )
        summary = tracker.get_target_summary()
        assert summary["cost_usd"] == 0.0
        assert summary["calls"] == 1
        assert summary["prompt_tokens"] == 120
        assert summary["completion_tokens"] == 30
        assert summary["total_tokens"] == 150
        assert summary["by_stage"]["synthesize"]["calls"] == 1

    def test_record_entry_reflects_call(self):
        tracker = PipelineCostTracker()
        entry = tracker.record_llm_call(
            None,
            role="synthesize",
            model_name="openai/gpt-4o",
            stage="synthesize",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.002,
        )
        assert entry["role"] == "synthesize"
        assert entry["model_name"] == "openai/gpt-4o"
        assert entry["total_tokens"] == 15
        assert entry["cost_usd"] == 0.002
        assert entry["target_id"] is None

    def test_target_budget_raises_on_strict_exceedance(self):
        tracker = PipelineCostTracker(max_target_cost_usd=0.001)
        with pytest.raises(CostBudgetExceededError):
            tracker.record_llm_call(
                None,
                model_name="openai/gpt-4o",
                prompt_tokens=1000,
                completion_tokens=1000,
                cost_usd=0.01,
            )

    def test_cost_equal_to_limit_does_not_raise(self):
        tracker = PipelineCostTracker(max_target_cost_usd=1.0)
        tracker.record_llm_call(
            None,
            model_name="openai/gpt-4o",
            prompt_tokens=1,
            completion_tokens=1,
            cost_usd=1.0,
        )
        tracker.check_budget()
        assert tracker.get_target_summary()["cost_usd"] == 1.0

    def test_batch_budget_survives_reset_target(self):
        tracker = PipelineCostTracker(max_batch_cost_usd=0.001)
        for i in range(3):
            tracker.reset_target(f"t{i}")
            if i == 2:
                with pytest.raises(CostBudgetExceededError):
                    tracker.record_llm_call(
                        None,
                        model_name="openai/gpt-4o",
                        prompt_tokens=10,
                        completion_tokens=10,
                        cost_usd=0.0004,
                    )
            else:
                tracker.record_llm_call(
                    None,
                    model_name="openai/gpt-4o",
                    prompt_tokens=10,
                    completion_tokens=10,
                    cost_usd=0.0004,
                )
        assert tracker.get_batch_summary()["targets_seen"] == 3

    def test_reset_target_clears_target_keeps_batch(self):
        tracker = PipelineCostTracker()
        tracker.record_llm_call(
            None,
            model_name="openai/gpt-4o",
            stage="router",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.001,
        )
        tracker.reset_target("t2")
        target_summary = tracker.get_target_summary()
        assert target_summary["target_id"] == "t2"
        assert target_summary["calls"] == 0
        assert target_summary["prompt_tokens"] == 0
        assert target_summary["completion_tokens"] == 0
        assert target_summary["cost_usd"] == 0.0
        batch_summary = tracker.get_batch_summary()
        assert batch_summary["prompt_tokens"] == 10
        assert batch_summary["completion_tokens"] == 5
        assert batch_summary["targets_seen"] == 1

    def test_set_limits_keeps_existing_on_none(self):
        tracker = PipelineCostTracker(max_target_cost_usd=2.0)
        tracker.set_limits(max_target_cost_usd=None)
        # set_limits(None) preserved the 2.0 limit, so the 3.0 call rightly raises.
        with pytest.raises(CostBudgetExceededError):
            tracker.record_llm_call(
                None,
                model_name="openai/gpt-4o",
                prompt_tokens=1,
                completion_tokens=1,
                cost_usd=3.0,
            )
        with pytest.raises(CostBudgetExceededError):
            tracker.check_budget()


# ---------------------------------------------------------------------------
# 8. RunMetricsCSVLogger: upsert dedupe, comma quoting, reload from disk
# ---------------------------------------------------------------------------


def _metrics_logger(tmp_path: Path) -> RunMetricsCSVLogger:
    return RunMetricsCSVLogger(tmp_path / "run_metrics.csv")


class TestRunMetricsCSVLogger:
    def test_upsert_deduplicates_by_target_id_and_merges(self, tmp_path):
        logger = _metrics_logger(tmp_path)
        logger.upsert_row({"target_id": "t1", "status": "ok", "reason": "first"})
        logger.upsert_row({"target_id": "t1", "status": "done"})
        logger.upsert_row({"target_id": "t2", "status": "fail", "reason": "other"})
        rows = logger.get_rows()
        assert len(rows) == 2
        t1 = next(r for r in rows if r["target_id"] == "t1")
        assert t1["status"] == "done"
        assert t1["reason"] == "first"  # merged with previous row

    def test_upsert_without_target_id_raises(self, tmp_path):
        logger = _metrics_logger(tmp_path)
        with pytest.raises(ValueError):
            logger.upsert_row({"status": "ok"})

    def test_commas_inside_reason_survive_round_trip(self, tmp_path):
        logger = _metrics_logger(tmp_path)
        reason = "failed, retried, then succeeded"
        logger.upsert_row({"target_id": "t1", "status": "ok", "reason": reason})
        reloaded = RunMetricsCSVLogger(tmp_path / "run_metrics.csv")
        row = next(r for r in reloaded.get_rows() if r["target_id"] == "t1")
        assert row["reason"] == reason

    def test_reinstantiation_reloads_saved_rows(self, tmp_path):
        logger = _metrics_logger(tmp_path)
        logger.upsert_row({"target_id": "t1", "status": "ok", "reason": "r1"})
        logger.upsert_row({"target_id": "t2", "status": "fail", "reason": "r2"})
        reloaded = RunMetricsCSVLogger(tmp_path / "run_metrics.csv")
        rows = reloaded.get_rows()
        assert sorted(r["target_id"] for r in rows) == ["t1", "t2"]
        by_id = {r["target_id"]: r for r in rows}
        assert by_id["t1"]["status"] == "ok"
        assert by_id["t2"]["status"] == "fail"
        assert set(rows[0]) == set(RunMetricsCSVLogger.DEFAULT_COLUMNS)


# ---------------------------------------------------------------------------
# 9. prompts/*.md sanity checks
# ---------------------------------------------------------------------------


class TestPromptFiles:
    def test_exactly_four_expected_prompt_files_exist(self):
        expected = {
            "01_target_triage.md",
            "02_harness_synthesis.md",
            "03_schema_self_correction.md",
            "04_harness_repair.md",
        }
        md_files = {p.name for p in PROMPTS_DIR.glob("*.md")}
        assert md_files == expected
        assert len(list(PROMPTS_DIR.glob("*.md"))) == 4

    def test_prompts_have_no_frontmatter_or_model_key(self):
        for path in sorted(PROMPTS_DIR.glob("*.md")):
            text = path.read_text(encoding="utf-8")
            assert not text.lstrip().startswith("---"), f"{path.name} has frontmatter"
            assert "model:" not in text, f"{path.name} contains a model: key"

    def test_schema_self_correction_has_validation_error_placeholder(self):
        text = (PROMPTS_DIR / "03_schema_self_correction.md").read_text(encoding="utf-8")
        assert "{validation_error}" in text

    def test_harness_synthesis_lists_all_21_fdp_methods(self):
        assert len(EXPECTED_FDP_METHODS) == 21
        text = "\n".join(
            p.read_text(encoding="utf-8")
            for p in (PROMPTS_DIR.parent / "references" / "kb" / "python").rglob("*.md")
        )
        for method in sorted(EXPECTED_FDP_METHODS):
            assert method in text, f"{method} missing from the Python offline KB markdown files"