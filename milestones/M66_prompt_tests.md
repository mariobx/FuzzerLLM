# M66 — Prompt Agnosticism Tests (`tests/test_config_and_cost.py` + `tests/test_m61_m66.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers

## Part A: `tests/test_config_and_cost.py`
In `TestPromptFiles.test_harness_synthesis_lists_all_21_fdp_methods`:
- Keep verifying `len(EXPECTED_FDP_METHODS) == 21`, AND check that all 21 methods appear in the **Python offline KB** (`references/kb/python/`) rather than forcing Python-only Atheris FDP methods into the language-agnostic `prompts/02_harness_synthesis.md`.
- Keep all other tests in `TestPromptFiles` intact!

## Part B: `tests/test_m61_m66.py`
Write offline unit tests covering:
1. All 4 files in `prompts/` exist, have no frontmatter, no `model:` key, and contain ZERO mentions of `atheris`, `AtherisHarnessSpec`, `TestOneInput`, `ananke`, `nyx`, `10.109.`, `100.115.`.
2. `render_prompt()` substitutes `{language}`, `{engine}`, `{language_guidance}`, `{allowed_api_methods}`, `{validation_error}` cleanly without crashing on literal `{` or `}` characters in values or templates.
3. `render_prompt("02_harness_synthesis.md", ...)` works for every registered backend (`python`, `c`, `cpp`, `rust`, `go`, `js`, `ts`).
4. `multilang_pipeline._build_schema_hint(...)` and `_repair_spec` load from `prompts/*.md` (verify via checking rendered output contains guidance and exact `target_id`/`target_callable`).
5. `pytest tests/test_config_and_cost.py tests/test_m61_m66.py -q` passes with zero network calls.

## Verification
- `ruff check tests/test_config_and_cost.py tests/test_m61_m66.py`
- `pytest tests/test_config_and_cost.py tests/test_m61_m66.py -q`
