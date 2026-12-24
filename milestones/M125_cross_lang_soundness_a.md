# M125: Cross-Language Static Soundness — C/C++ & Rust

## Goal
Tighten static soundness validation for **C/C++** (`src/fuzzer_llm/backends/c_cpp/validator.py`) and **Rust** (`src/fuzzer_llm/backends/rust/validator.py`) to prevent bogus `GOLD` ratings on harnesses that cannot compile or link cleanly in a real sandbox.

## Exact Checks to Add (Pure Static, Zero Execution)
1. **C/C++ (`src/fuzzer_llm/backends/c_cpp/validator.py`)**:
   - Ensure `LLVMFuzzerTestOneInput` (for `libfuzzer` engine) actually matches signature `(const uint8_t *, size_t)` (flag `invalid_entrypoint_sig` error if wrong!).
   - In C++ mode, if `FuzzedDataProvider` is referenced in `harness_body` / `helper_code`, verify `fuzzer/FuzzedDataProvider.h` is included or auto-added by emitter (warning/error if missing).
   - Detect unmatched braces/parens outside strings/comments (`unbalanced_delimiters` error).
   - Flag invalid `fuzz.dict` control-character escapes in `spec.dict_tokens`? (No — `bundle_exporter.py` already handles escaping; instead warn if any `spec.dict_tokens` entry is empty or > 128 chars: `invalid_dict_token` warning.)
2. **Rust (`src/fuzzer_llm/backends/rust/validator.py`)**:
   - If `spec.harness_body` uses `Arbitrary` or `Unstructured`, verify `arbitrary` import or auto-import matches emitter (flag `missing_arbitrary_import` if helper/body uses `arbitrary::` with incompatible custom macro).
   - Detect unbalanced braces/parens outside strings/comments/raw-strings/char literals (`unbalanced_delimiters` error).
   - Flag `todo!()`, `unimplemented!()`, or `panic!()` placeholder bodies with `stub_harness_body` error (never let stub harnesses pass `CLEAN`/`GOLD`!).

## Constraints
- Only edit `src/fuzzer_llm/backends/c_cpp/validator.py` and `src/fuzzer_llm/backends/rust/validator.py`.
- Preserve all existing passing tests (`tests/test_c_cpp_backend.py`, `tests/test_rust_backend.py`, `tests/test_m75_m83` if any, `tests/test_audit_fixes.py`).
- Pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`).
