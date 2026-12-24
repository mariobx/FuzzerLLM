# M77 — Language Focus: C++ (libFuzzer/AFL++) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/c_cpp/validator.py`

## Concrete Checks to Add (C++ mode: `is_cpp`)
1. `cpp_raw_new_without_delete` (`severity="warning"`): if `\bnew\s+[A-Za-z_]` appears without `\bdelete\b` or `std::(?:unique_ptr|shared_ptr|make_unique|make_shared)`, warn about leak/RAII.
2. `cpp_empty_std_exception_catch` (`severity="error"`): flag empty `catch\s*\([^)]*std::exception[^)]*\)\s*\{\s*\}` swallowing errors silently.
3. `cpp_reinterpret_cast` (`severity="warning"`): warn on `reinterpret_cast<` inside harness code.
4. `cpp_fdp_inverted_range` (`severity="error"`): detect `ConsumeIntegralInRange<[^>]*>\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\)` where `min > max`.

## Verification
- `ruff check src/fuzzer_llm/backends/c_cpp/validator.py`
- `pytest tests/test_backends.py -q`
