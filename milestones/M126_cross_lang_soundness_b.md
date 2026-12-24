# M126: Cross-Language Static Soundness — Go, JS/TS, Kotlin & Swift

## Goal
Tighten static soundness checks across **Go, JS/TS, Kotlin, and Swift** validators so stub bodies, unbalanced delimiters, and unimported target references never slip through as `GOLD`.

## Exact Checks to Add (Pure Static, Zero Execution)
1. **Go (`src/fuzzer_llm/backends/go/validator.py`)**:
   - Flag placeholder `panic("TODO")`, empty fuzz body, or `t.Fatal("not implemented")` as `stub_harness_body` error.
   - Check balanced `{}` / `()` outside strings/raw strings/comments (`unbalanced_delimiters` error).
2. **JS/TS (`src/fuzzer_llm/backends/js_ts/validator.py`)**:
   - Flag placeholder `throw new Error("TODO")` / `not implemented` as `stub_harness_body` error.
   - Check balanced `{}` / `()` outside strings/template literals/comments (`unbalanced_delimiters` error).
3. **Kotlin (`src/fuzzer_llm/backends/kotlin/validator.py`)**:
   - Flag `TODO(` / `NotImplementedError` placeholder bodies as `stub_harness_body` error.
   - Check balanced `{}` / `()` outside strings/raw strings/comments (`unbalanced_delimiters` error).
4. **Swift (`src/fuzzer_llm/backends/swift/validator.py`)**:
   - Flag `fatalError("TODO")` / `fatalError("not implemented")` placeholder bodies as `stub_harness_body` error.
   - Check balanced `{}` / `()` outside strings/comments (`unbalanced_delimiters` error).

## Constraints
- Only edit the 4 validator files listed above.
- Keep zero false positives on existing passing tests (`tests/test_go_backend.py`, `tests/test_js_ts_backend.py`, `tests/test_kotlin_backend.py`, `tests/test_swift_backend.py`, `tests/test_audit_fixes.py`).
- Pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`).
