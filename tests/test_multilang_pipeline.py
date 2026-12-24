"""End-to-end tests for M22 multi-language static-only pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from fuzzer_llm.multilang_pipeline import discover_and_rank_targets, parse_languages, run_multilang_batch
from fuzzer_llm.system_config import SYSTEM_CONFIG, StageLLMConfig


def _make_fake_predict(outputs: list[str]):
    queue = list(outputs)

    def _factory(*_args, **_kwargs):
        class _Pred:
            def __call__(self, *_a, **_kw):
                return SimpleNamespace(spec_json=queue.pop(0))

        return _Pred()

    return _factory


def _stage_configs() -> dict[str, StageLLMConfig]:
    return {
        "router": StageLLMConfig(stage="router", model="openai/mock", asked_model="local/mock", is_local=True),
        "synthesize": StageLLMConfig(stage="synthesize", model="openai/mock", asked_model="local/mock", is_local=True),
        "repair": StageLLMConfig(stage="repair", model="openai/mock", asked_model="local/mock", is_local=True),
    }


def test_parse_languages_and_system_config_prefixes() -> None:
    assert parse_languages(["python,c", "rust"]) == ["python", "c", "rust"]
    cfg_u = SYSTEM_CONFIG.resolve_stage_llm_config(
        "synthesize", model="custom/ornith", api_base="http://127.0.0.1:11435/v1"
    )
    assert cfg_u.api_base == "http://127.0.0.1:11435/v1"
    assert cfg_u.model == "openai/custom/ornith"
    assert cfg_u.is_local is True
    cfg_k = SYSTEM_CONFIG.resolve_stage_llm_config("synthesize", model="kimi/kimi-k2")
    assert cfg_k.api_base == "https://api.kimi.ai/coding/v1"
    assert cfg_k.is_local is False


def test_multilang_batch_synthesizes_repairs_and_exports_c_bundle(tmp_path: Path, monkeypatch) -> None:
    src = tmp_path / "repo"
    src.mkdir()
    (src / "frame.h").write_text(
        "#include <stdint.h>\n#include <stddef.h>\nint decode_frame(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (src / "frame.c").write_text(
        '#include "frame.h"\n'
        "int decode_frame(const uint8_t *data, size_t size) {\n"
        "    if (size < 4 || !data) return -1;\n"
        "    return (int)(data[0] ^ data[1] ^ data[2] ^ data[3]);\n"
        "}\n",
        encoding="utf-8",
    )
    # First output triggers schema correction (not JSON); second fails static check (system()); third is GOLD.
    bad_schema = "not json at all"
    bad_static = json.dumps(
        {
            "target_import_or_header": "frame.h",
            "target_callable": "decode_frame",
            "harness_body": 'system("ls");\nif (size < 4) return 0;\ndecode_frame(data, size);\nreturn 0;\n',
            "invariants": ["returns 0 cleanly"],
            "seed_inputs": [{"name": "s0", "content_hex": "01020304"}],
        }
    )
    good_c = json.dumps(
        {
            "target_import_or_header": "frame.h",
            "target_callable": "decode_frame",
            "harness_body": "if (size < 4) return 0;\n(void)decode_frame(data, size);\nreturn 0;\n",
            "invariants": ["never crashes on short or arbitrary frame bytes"],
            "seed_inputs": [{"name": "s0", "content_hex": "01020304"}],
            "dict_tokens": ["HDR"],
        }
    )
    monkeypatch.setattr("dspy.Predict", _make_fake_predict([bad_schema, bad_static, good_c]))

    out_dir = tmp_path / "run"
    summaries = run_multilang_batch(
        src,
        out_dir,
        _stage_configs(),
        languages=["c"],
        limit=1,
        max_repairs=2,
        lm_overrides={"synthesize": SimpleNamespace(model="mock", history=[]), "repair": SimpleNamespace(model="mock", history=[])},
    )
    assert len(summaries) == 1
    s = summaries[0]
    assert s.status == "completed"
    assert s.language == "c"
    assert s.error_count == 0
    assert s.calls_target is True
    assert s.repair_attempts == 1
    assert s.quality_tier == "GOLD"

    bundle = Path(s.bundle_dir or "")
    assert (bundle / "fuzz_target.c").is_file()
    assert (bundle / "build.sh").is_file()
    assert (bundle / "run.sh").is_file()
    assert (bundle / "seeds" / "seed_000.bin").is_file()
    assert (bundle / "reports" / "static_checks.json").is_file()
    assert (bundle / "reports" / "repair_history.json").is_file()
    assert (out_dir / "target_ranking.json").is_file()
    assert (out_dir / "metadata_index.json").is_file()


def test_scanner_skips_example_and_docs_dirs(tmp_path: Path) -> None:
    src = tmp_path / "repo"
    (src / "example").mkdir(parents=True)
    (src / "docs").mkdir(parents=True)
    (src / "lib").mkdir(parents=True)
    (src / "example" / "demo.c").write_text("int demo_parse(const char *s) { if (!s) return 0; return 1; }\n")
    (src / "docs" / "sample.py").write_text("def parse_doc(data: bytes):\n    if not data:\n        return None\n    return data\n")
    (src / "lib" / "real.py").write_text("def parse_real(data: bytes):\n    if not data:\n        return None\n    return data\n")
    ranked, _ckg, rejected = discover_and_rank_targets(src, all_targets=True)
    assert [r.qualname for r in ranked] == ["parse_real"]
    assert len(rejected) == 2
