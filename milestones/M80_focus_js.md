# M80 — Language Focus: JavaScript (Jazzer.js) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/js_ts/validator.py`

## Concrete Checks to Add (apply to JS & TS where relevant)
1. `js_prototype_pollution_risk` (`severity="warning"`): warn on `__proto__` or `constructor.prototype` inside harness code.
2. `js_buffer_alloc_unsafe` (`severity="warning"`): warn on `Buffer.allocUnsafe(` (uninitialized memory can cause nondeterminism).
3. `js_unsandboxed_write` (`severity="warning"`): warn on `fs.writeFileSync(` / `fs.writeFile(` without `mkdtemp` / `tmpdir`.
4. `js_unbounded_length_guard` (`severity="warning"`): warn if `data.length` is never checked when `data.toString(` or `consumeRemainingAsString(` is called.

## Verification
- `ruff check src/fuzzer_llm/backends/js_ts/validator.py`
- `pytest tests/test_backends.py -q`
