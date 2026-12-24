# M78 — Language Focus: Rust (cargo-fuzz/LibAFL) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/rust/validator.py`

## Concrete Checks to Add
1. `rust_mem_leak_api` (`severity="warning"`): warn on `std::mem::forget(` / `mem::forget(` / `Box::leak(` inside fuzz harness (causes OOM under sustained fuzzing).
2. `rust_unchecked_unwrap` (`severity="error"`): flag `.unwrap_unchecked(` and `.expect_unchecked(` as unsafe UB in fuzz targets.
3. `rust_unchecked_index` (`severity="warning"`): warn when `&data[` or `data[` appears with literal/variable index without `.get(` or `.len()` / `is_empty()` guard in `spec.harness_body`.
4. `rust_unsandboxed_fs_write` (`severity="warning"`): warn on `std::fs::write(` / `fs::write(` without `temp` / `TempDir`.

## Verification
- `ruff check src/fuzzer_llm/backends/rust/validator.py`
- `pytest tests/test_backends.py -q`
