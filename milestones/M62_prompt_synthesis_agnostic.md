# M62 — Language-Agnostic `prompts/02_harness_synthesis.md`

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File (ONLY):** `prompts/02_harness_synthesis.md`

## Goal
Rewrite `prompts/02_harness_synthesis.md` to target the **language-agnostic `HarnessSpec` v2.0** schema using `{language}`, `{engine}`, `{language_guidance}`, and `{allowed_api_methods}` placeholders, removing legacy `AtherisHarnessSpec` / `atheris.Setup` / `TestOneInput` / Python-only forbidden patterns.

## Exact Requirements
1. NO YAML frontmatter (`---`) and NO `model:` key anywhere in the file.
2. Describe every `HarnessSpec` v2.0 field:
   - `schema_version` (`"2.0"`), `target_id`, `language`, `engine`, `is_fuzzable`, `ineligibility_reason`, `strategy` (`stateless_function`, `stateful_object`, `file_io_sandbox`, `async_coroutine`, `mock_isolated`, `custom_mutator`), `target_import_or_header`, `target_callable`, `container_type`, `extra_imports`, `expected_errors`, `helper_code`, `harness_body`, `invariants`, `seed_inputs`, `dict_tokens`, `max_len`.
3. Include exact placeholders: `{language}`, `{engine}`, `{language_guidance}`, `{allowed_api_methods}`.
4. List language-neutral forbidden patterns (spawning shell/OS commands, dynamic eval/exec, deleting arbitrary files, infinite sleeps, broad catch-all/panic swallowing, mocking the target callable itself, hardcoded constant inputs).
5. Note on `expected_errors`: must contain only narrow domain errors, never catch-all base exceptions/errors/panics.
6. Note on `invariants`: real property assertions (round-trip, idempotence, bounds, determinism), never tautologies.
7. Zero mention of `atheris`, `AtherisHarnessSpec`, `TestOneInput`, `pip install`, `ValueError`, `OSError`, `ananke`, `nyx`, or any personal hostname/IP/backend.
8. *(Note: `tests/test_config_and_cost.py::TestPromptFiles::test_harness_synthesis_lists_all_21_fdp_methods` will be updated in M66 to check `references/kb/python/` instead of `prompts/02_harness_synthesis.md`.)*

## Verification
- `! rg -i "atheris|AtherisHarnessSpec|TestOneInput|pip install" prompts/02_harness_synthesis.md`
- `rg -F "{language}" prompts/02_harness_synthesis.md && rg -F "{engine}" prompts/02_harness_synthesis.md && rg -F "{allowed_api_methods}" prompts/02_harness_synthesis.md && rg -F "{language_guidance}" prompts/02_harness_synthesis.md`

## DO NOT
- Do NOT edit any file other than `prompts/02_harness_synthesis.md`.
- Do NOT add extra `.md` files to `prompts/`.
