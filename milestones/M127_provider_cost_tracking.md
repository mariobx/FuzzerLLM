# M127: Accurate Cloud/Nous Provider Cost Tracking

## Goal
Patch `src/fuzzer_llm/cost_tracker.py` so cloud models routed via Nous/OpenRouter/DeepSeek/Kimi/Anthropic/OpenAI record real USD estimates instead of silently reporting `$0.00` when `litellm.completion_cost()` does not know the prefixed model ID.

## Exact Changes in `src/fuzzer_llm/cost_tracker.py`
1. Add `DEFAULT_MODEL_PRICES_PER_MTOK: dict[str, tuple[float, float]]` mapping normalized lowercase substrings (input USD/M, output USD/M):
   - `"claude-haiku-5.5"`: `(0.10, 0.50)`
   - `"gpt-6-luna"`: `(0.10, 0.50)`
   - `"deepseek-v4.1-flash-1214"`: `(0.08, 0.30)`
   - `"deepseek-v4.1-flash"`: `(0.08, 0.30)`
   - `"kimi-k2.5"`: `(0.60, 2.50)`
   - `"kimi-k2"`: `(0.60, 2.50)`
   *(Note: fallback rates are best-effort defaults used ONLY when `cost_usd is None` and `litellm.completion_cost` returns `0.0` or fails! Users can override per-call via `cost_usd=` or `price_overrides=`.)*
2. Add helper `estimate_model_cost(model_name: str, prompt_tokens: int, completion_tokens: int, *, price_overrides: dict[str, tuple[float, float]] | None = None) -> tuple[float, bool]` returning `(cost_usd, matched)`:
   - Checks `price_overrides` first (case-insensitive substring match), then `DEFAULT_MODEL_PRICES_PER_MTOK` (longest key match first).
   - If matched, returns `((prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0, True)`.
   - Otherwise returns `(0.0, False)`.
3. Track `unpriced_calls: int` in `_new_totals()` and `_new_stage_entry()` (keeping all existing keys untouched!).
4. In `record_llm_call(...)`:
   - Local model (`_is_local_model(...)` True): `computed_cost = 0.0`, `is_unpriced = False`.
   - Explicit `cost_usd is not None`: `computed_cost = float(cost_usd)`, `is_unpriced = False`.
   - Else try `_litellm_completion_cost(response)`. If `> 0.0`, use it (`is_unpriced = False`).
   - Else call `estimate_model_cost(model_name, prompt_tokens, completion_tokens, price_overrides=self._price_overrides)`.
   - If still not matched and `(prompt_tokens + completion_tokens) > 0`, mark `is_unpriced = True` (increment `unpriced_calls` and include `"is_unpriced_cloud": True` on the returned entry dict; otherwise `"is_unpriced_cloud": False`).
   - Also keep `self._price_overrides: dict[str, tuple[float, float]]` initialized to `{}` in `__init__` (optional kwarg `price_overrides: dict[str, tuple[float, float]] | None = None`).
5. Include `"unpriced_calls"` in `get_target_summary()` and `get_batch_summary()`.
6. **Preserve 100% backwards compatibility** with `tests/test_config_and_cost.py` and `tests/test_events_and_cost_extra.py`!

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/cost_tracker.py`
- `.venv/bin/pytest tests/test_config_and_cost.py tests/test_events_and_cost_extra.py -q`
