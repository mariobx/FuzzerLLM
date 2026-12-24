# M82 — Language Focus: Kotlin (Jazzer JVM) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/kotlin/validator.py`

## Concrete Checks to Add
1. `kotlin_global_scope` (`severity="warning"`): warn on `GlobalScope.launch` / `GlobalScope.async` (leaked coroutines across fuzz iterations).
2. `kotlin_unbounded_array_alloc` (`severity="error"`): flag `ByteArray(data.consumeInt())` or `Array(data.consumeInt())` without range bounds (instant OOM).
3. `kotlin_unsandboxed_file_write` (`severity="warning"`): warn on `.writeText(` / `.writeBytes(` without `createTemp` / `temp`.
4. `kotlin_run_blocking_hint` (`severity="warning"`): warn on `runBlocking` when `spec.strategy != "async_coroutine"`.

## Verification
- `ruff check src/fuzzer_llm/backends/kotlin/validator.py`
- `pytest tests/test_kotlin_backend.py -q`
