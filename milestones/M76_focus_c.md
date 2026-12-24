# M76 — Language Focus: C (libFuzzer/AFL++) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/c_cpp/validator.py`

## Concrete Checks to Add (C mode: `not is_cpp`)
1. `c_alloc_without_free` (`severity="warning"`): if `\b(?:malloc|calloc|strdup)\s*\(` appears and `\bfree\s*\(` does not appear in `emitted_code`, warn about per-iteration memory leak (OOMs libFuzzer).
2. `c_unbounded_malloc` (`severity="warning"`): if `\bmalloc\s*\(\s*size\b` appears without any `size >` / `size >=` / `size <` upper-bound check in `harness_body`, warn.
3. `c_file_without_fclose` (`severity="warning"`): if `\bfopen\s*\(` appears without `\bfclose\s*\(`, warn.
4. `c_gets_or_sprintf` (`severity="warning"`): flag `\b(?:gets|sprintf|strcpy|strcat)\s*\(` inside harness code as unsafe helper calls.

## Verification
- `ruff check src/fuzzer_llm/backends/c_cpp/validator.py`
- `pytest tests/test_backends.py -q`
