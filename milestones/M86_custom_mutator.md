# M86 — AFL++ Custom Mutator Skeleton (`src/fuzzer_llm/export/custom_mutator.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/export/custom_mutator.py`

## Exact Spec
Pure string generator for AFL++ custom mutator skeletons (zero execution).
- Function `render_aflpp_python_mutator(tokens: list[str], *, max_size: int = 4096) -> str`:
  - Emit valid Python syntax (`ast.parse`-clean) implementing `init(seed)`, `fuzz(buf, add_buf, max_size)`, `deinit()` using only stdlib `random`.
  - Embed sanitized `TOKENS = [...]` (capped at 64 entries) and deterministic token-injection / splicing mutation.
- Function `render_aflpp_c_mutator(tokens: list[str], *, max_size: int = 4096) -> str`:
  - Emit valid C skeleton implementing `afl_custom_init`, `afl_custom_fuzz`, `afl_custom_deinit` with safe bounds checks against `max_size`.

## Verification
- `ruff check src/fuzzer_llm/export/custom_mutator.py`
