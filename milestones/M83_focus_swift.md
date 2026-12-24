# M83 — Language Focus: Swift (libFuzzer) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/swift/validator.py`

## Concrete Checks to Add
1. `swift_raw_cstring_unterminated` (`severity="warning"`): warn on `String(cString:` applied directly to raw fuzz buffer without explicit null-terminated copy.
2. `swift_manual_alloc_leak` (`severity="warning"`): warn when `.allocate(` appears without matching `.deallocate(`.
3. `swift_leaked_async_task` (`severity="warning"`): warn on `DispatchQueue.global` or unstructured `Task {` inside `LLVMFuzzerTestOneInput`.
4. `swift_silent_try_optional` (`severity="warning"`): warn when `try? ` appears without handling `nil` or counting failures (can mask errors).

## Verification
- `ruff check src/fuzzer_llm/backends/swift/validator.py`
- `pytest tests/test_swift_backend.py -q`
