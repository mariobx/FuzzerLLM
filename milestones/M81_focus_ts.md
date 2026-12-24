# M81 — Language Focus: TypeScript (Jazzer.js) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/js_ts/validator.py`

## Concrete Checks to Add (TS mode: `is_ts`)
1. `ts_ignore_directive` (`severity="warning"`): warn on `@ts-ignore` or `@ts-nocheck` comments in emitted TS harness.
2. `ts_double_cast_unknown` (`severity="warning"`): warn on `as\s+unknown\s+as\b` unsafe type erasure in harness body.
3. `ts_explicit_extension_import` (`severity="warning"`): warn on relative imports ending in `.ts"` or `.ts'` (breaks CommonJS/ts-node/Jazzer resolution).
4. `ts_excessive_any` (`severity="warning"`): warn if `: any\b` appears 3 or more times in emitted TS harness.

## Verification
- `ruff check src/fuzzer_llm/backends/js_ts/validator.py`
- `pytest tests/test_backends.py -q`
