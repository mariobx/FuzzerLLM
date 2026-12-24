# M63 — Language-Agnostic `prompts/03_schema_self_correction.md`

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File (ONLY):** `prompts/03_schema_self_correction.md`

## Goal
Rewrite `prompts/03_schema_self_correction.md` so it targets `HarnessSpec` v2.0 across ALL languages with `{validation_error}` preserved, removing all legacy `AtherisHarnessSpec`, `atheris.Setup`, and Python-specific exception names.

## Exact Requirements
1. NO YAML frontmatter (`---`) and NO `model:` key anywhere in the file.
2. MUST contain `{validation_error}`.
3. Reference `HarnessSpec` v2.0, `helper_code`, `harness_body`, `target_callable`, `expected_errors`, and `invariants` (NOT `AtherisHarnessSpec`, `test_one_input_body`, `expected_exceptions`, `fdp`, or `atheris.Setup`/`atheris.Fuzz`).
4. Instruct the model to make minimal in-place corrections, keep `expected_errors` narrow (forbid broad base exception/error/panic catch-alls), preserve the target callable call, and return ONLY the corrected JSON object with no prose or code fences.
5. Zero mention of `atheris`, `ValueError`, `RecursionError`, `SystemExit`, `KeyboardInterrupt`, `ananke`, `nyx`, or any personal hostname/IP/backend.

## Verification
- `pytest tests/test_config_and_cost.py -k "test_schema_self_correction_has_validation_error_placeholder or test_prompts_have_no_frontmatter" -q`
- `! rg -i "atheris|AtherisHarnessSpec|test_one_input_body|expected_exceptions" prompts/03_schema_self_correction.md`

## DO NOT
- Do NOT edit any file other than `prompts/03_schema_self_correction.md`.
