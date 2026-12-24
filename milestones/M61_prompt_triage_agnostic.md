# M61 — Language-Agnostic `prompts/01_target_triage.md`

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File (ONLY):** `prompts/01_target_triage.md`

## Goal
Rewrite `prompts/01_target_triage.md` so it is completely **language-agnostic** and removes hardcoded Atheris/Python-only assumptions while preserving the exact JSON triage output schema and strategy names.

## Exact Requirements
1. NO YAML frontmatter (`---`) and NO `model:` key anywhere in the file.
2. Replace `Atheris` with parameterized wording using `{language}` and `{engine}` placeholders.
3. Preserve all 8 JSON fields:
   - `is_fuzzable`: boolean
   - `ineligibility_reason`: string or null
   - `recommended_strategy`: exactly one of `stateless_function`, `stateful_object`, `stateful_class`, `file_io_sandbox`, `async_coroutine`, `mock_isolated`, `custom_mutator`
   - `risk_score`: integer 1 to 10
   - `needs_mocking`: boolean
   - `needs_temp_files`: boolean
   - `is_async`: boolean
   - `rationale`: string
4. Keep strategy guidance concise and language-neutral (do NOT mention `asyncio.new_event_loop()` or `asyncio.run()`; refer to async event loops/runtimes generically).
5. End with the rule to emit only one JSON object with no non-JSON prose.
6. Zero mention of `atheris`, `ananke`, `nyx`, or any personal hostname/IP/backend.

## Verification
- `pytest tests/test_config_and_cost.py -k TestPromptFiles -q` (must pass!)
- `! rg -i "atheris|asyncio" prompts/01_target_triage.md`

## DO NOT
- Do NOT edit any file other than `prompts/01_target_triage.md`.
- Do NOT add extra `.md` files to `prompts/`.
