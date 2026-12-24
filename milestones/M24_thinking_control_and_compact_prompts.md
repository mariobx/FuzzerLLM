# M24 — Local Reasoning/Thinking Control & Compact Prompts

> Discovered during Round 1 live OSS benchmarks (`unsloth/ornith` and `MiMo-V2.6-Distill-Qwen-9B`):
> - Without disabling thinking, reasoning models burned all `6144–8192` tokens inside `<think>`/`reasoning_content` and returned truncated/empty JSON. Probing `extra_body={"chat_template_kwargs": {"enable_thinking": False}}` dropped latency from `>180s (truncated)` to **`0.165s`**.
> - Prompts averaged ~`4,900` tokens just for `jsmn_parse`, making slower edge GPUs (`~70 tok/s` prefill, `~13 tok/s` decode) stall for 6–8 minutes per call.

## Scope (for `coi` worker in `/tmp/wt-m24`)
1. `src/fuzzer_llm/system_config.py`:
   - Add `disable_thinking: bool = False` and `reasoning_effort: str | None = None` fields on `StageLLMConfig` (and `fuzzer_llm_disable_thinking: bool = False` env var on `SystemEnvironmentConfig`).
   - Accept `disable_thinking: bool | None = None` and `reasoning_effort: str | None = None` in `resolve_stage_llm_config(...)`.
   - In `build_dspy_lm(cfg)`: when `cfg.disable_thinking` is True, pass `extra_body={"chat_template_kwargs": {"enable_thinking": False}}` (and if `cfg.reasoning_effort` is set, include `"reasoning_effort": cfg.reasoning_effort` in kwargs). Never pass `response_format`.
   - Reduce `STAGE_DEFAULT_TIMEOUTS` for `synthesize`/`repair` from `600` to `240` seconds (wait — check if `test_config_and_cost.py` asserts `600` first! Update test if changed).
2. `src/fuzzer_llm/cli/fuzz_cmd.py`:
   - Add `--disable-thinking` / `--enable-thinking` (default `False` so cloud/non-thinking models stay unaffected, easy to toggle for local reasoning models) and `--reasoning-effort TEXT` flags, passing both into `_resolve_stage_configs`.
3. `src/fuzzer_llm/multilang_pipeline.py`:
   - Tighten `_build_schema_hint` and `src_block` / `kb_rules` / `usage_examples` slightly so typical synthesis prompts stay concise (~`1,200–2,000` tokens) without losing required API allowlists, forbidden rules, or target signature.
   - Add a `tests/test_thinking_control.py` verifying `disable_thinking=True` populates `extra_body` and `reasoning_effort` passes through without `response_format`.
