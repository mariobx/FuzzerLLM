# M65 — Wire `render_prompt()` in `prompt_loader.py` and `multilang_pipeline.py`

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (2 disjoint files: `prompt_loader.py`, then `multilang_pipeline.py`)

## Part A: `src/fuzzer_llm/prompt_loader.py`
Add a safe template renderer `render_prompt` (do NOT break any existing functions or signatures):

```python
def render_prompt(
    filename: str,
    variables: dict[str, str] | None = None,
    *,
    prompts_dir: Path | None = None,
) -> str:
    """Load a prompt template and substitute {key} placeholders safely.

    Uses literal str.replace() per key so braces inside JSON examples or code
    snippets never raise KeyError/ValueError.
    """
    text = load_prompt(filename, prompts_dir)
    if not variables:
        return text
    for key, value in variables.items():
        text = text.replace(f"{{{key}}}", str(value))
    return text
```

Also update `_FALLBACK_PROMPTS` strings to be concise, language-neutral (zero Atheris references).

## Part B: `src/fuzzer_llm/multilang_pipeline.py`
1. Import `render_prompt` alongside `parse_llm_json` from `fuzzer_llm.prompt_loader`.
2. In `_build_schema_hint(backend, engine, default_header, symbol)`:
   - Load `prompts/02_harness_synthesis.md` via `render_prompt("02_harness_synthesis.md", {"language": symbol.language, "engine": engine, "language_guidance": lang_guide, "allowed_api_methods": allowed_api})` and include it cleanly (keeping the exact target-specific identity lines for `target_id`, `target_import_or_header`, `target_callable` so small models always emit the right IDs!).
3. In `_repair_spec(...)`:
   - Load `prompts/04_harness_repair.md` via `render_prompt("04_harness_repair.md", {"language": symbol.language, "engine": engine})` and append it to `instructions_text` alongside the schema hint and cycle note.
4. In `_synthesize_spec(...)` schema correction step:
   - Pass `render_prompt("03_schema_self_correction.md", {"validation_error": err or "invalid JSON"})` inside `stage_instructions` for `fixer(...)`.

## Verification
- `ruff check src/fuzzer_llm/prompt_loader.py src/fuzzer_llm/multilang_pipeline.py`
- `pytest tests/test_multilang_pipeline.py -q`

## DO NOT
- Do NOT break any existing function signatures in `prompt_loader.py` or `multilang_pipeline.py`.
- Do NOT use `str.format()` on prompt text containing JSON braces — ALWAYS use `str.replace()`.
- Do NOT make any network calls or execute target code.
