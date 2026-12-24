# M26 — Semantic Validator Rules & C++ Context Grounding

> Discovered via critical human-level code review of Round 3 (`12/14` GOLD, `85.7%`):
> Static syntax alone missed 4 real semantic/compile bugs that would break external fuzz builds:
> 1. **C++ (`inih`)**: `clang++ -fsyntax-only` resolved `/usr/include/INIReader.h` instead of `inih/cpp/INIReader.h`, and `helper_context` omitted `INIReader`'s constructors so the LLM guessed `INIReader reader;`.
> 2. **Rust (`rust-semver`)**: `Version.parse` used `crate::Version::parse` (invalid in `fuzz/fuzz_targets/` separate crate!) and `VersionReq.parse` emitted `assert!(reparsed.is_ok(), "displayed requirement {:?}...")` with missing format argument.
> 3. **Go (`godotenv`)**: `emitter.py` emitted `package target_test` instead of `package godotenv_test`.
> 4. **JS (`json5`)**: `parse` called `provider.consumeIntegral(0, 2)` (wrong arity; Jazzer.js `consumeIntegralInRange(0, 2)` takes `(min, max)`).

## Fixes (delegated to `coi` workers on `unsloth/ornith`, 1 file per brief)
1. `src/fuzzer_llm/backends/c_cpp/backend.py`: include `-I<src_dir>/<header_parent>` (via `symbol.file_path` or header search) before default paths so repo-local headers win over `/usr/include/`.
2. `src/fuzzer_llm/backends/rust/validator.py`: flag `crate::` references inside `fuzz_target!` (`cargo_fuzz_crate_path` error) and flag `assert!` / `assert_eq!` / `panic!` format strings containing `{}`/`{:?}` without matching argument count (`rust_format_arg_mismatch` error).
3. `src/fuzzer_llm/backends/js_ts/validator.py`: flag `consumeIntegral(a, b)` with 2 arguments (`jazzer_wrong_arity` error directing repair to `consumeIntegralInRange(min, max)`).
4. `src/fuzzer_llm/backends/go/emitter.py`: when `target_import_or_header` is `.` / `./...`, use `symbol.file_path` / `package <name>` (or `src_dir.name`) instead of hardcoded `target_test` when `symbol` is passed.
5. `src/fuzzer_llm/multilang_pipeline.py`: for C++ class methods (`container_type` or `.` in `qualname`), append matching header class constructor/declaration lines to `helper_context`.
