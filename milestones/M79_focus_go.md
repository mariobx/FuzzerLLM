# M79 — Language Focus: Go (`testing.F`) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/go/validator.py`

## Concrete Checks to Add
1. `go_unsafe_import` (`severity="error"`): flag `"unsafe"` import in Go fuzz harness.
2. `go_goroutine_in_fuzz` (`severity="warning"`): warn on `\bgo\s+func\s*\(` inside `f.Fuzz` (risks goroutine leaks / race flakes across iterations).
3. `go_missing_defer_close` (`severity="warning"`): if `os.Open(` or `os.Create(` appears without `defer` + `Close()`, warn.
4. `go_panic_in_harness` (`severity="warning"`): warn when raw `panic(` appears in harness body (prefer `t.Fatal`/`t.Error` for invariant failures).

## Verification
- `ruff check src/fuzzer_llm/backends/go/validator.py`
- `pytest tests/test_backends.py -q`
