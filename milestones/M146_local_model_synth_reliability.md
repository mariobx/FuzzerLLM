# M146: Local-Model Synthesis Reliability & Non-`:tee` DeepSeek Tuning

## Goal
Diagnose & fix why local `cascade` got `3 SYNTHESIS_FAILED` (`harness_body must be a non-empty string` / `Expected JSON object`) on `buggy_parsers.py`:
- In `src/fuzzer_llm/multilang_pipeline.py`, when `_call_lm_raw` catches a `dspy.JSONAdapter` failure OR empty response, check `lm.history[-1]` for raw completion text / `reasoning_content` fallback AND retry once with a compact direct JSON prompt when `raw_out` is empty or truncated.
- Ensure `src/fuzzer_llm/system_config.py` defaults OpenAI-compatible local endpoints cleanly with `max_tokens >= 6144`.
- Re-benchmark `nous/deepseek/deepseek-v4.1-flash-1214` (non-`:tee`!) vs `claude-haiku-5.5` vs improved local `cascade`.
