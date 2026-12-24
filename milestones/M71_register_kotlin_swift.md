# M71 — Register Kotlin & Swift in Backends, Pipeline & Doctor

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (3 disjoint files)

## Part A: `src/fuzzer_llm/backends/__init__.py`
Import and register `KotlinFuzzBackend` and `SwiftFuzzBackend` inside `load_all_backends()`.

## Part B: `src/fuzzer_llm/multilang_pipeline.py`
1. Add `"kotlin"` and `"swift"` to `_VALID_LANGS`.
2. Add `"kotlin"` and `"swift"` entries to `_LANGUAGE_GUIDANCE`:
   - `"kotlin"`: Jazzer JVM (`engine='jazzer-jvm'`), body inside `@JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider)`, bounded `consume*`, narrow exceptions, never `Throwable`/`Runtime.exec`/`ProcessBuilder`/`System.exit`/`!!`.
   - `"swift"`: libFuzzer (`engine='libfuzzer'`), body inside `@_cdecl("LLVMFuzzerTestOneInput") public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt` with `guard size > 0`, always `return 0`, never `try!`/`fatalError`/`Process`/`exit`.
3. Update `_default_import_or_header(symbol, src_dir)`:
   - For `"kotlin"`: extract `package ...` line if present in file, else `rel.stem`.
   - For `"swift"`: return top-level module directory name (or `rel.stem`).

## Part C: `src/fuzzer_llm/cli/doctor_cmd.py`
1. Update `_EXPECTED_KB_SUBDIRS` to include `"kotlin"`, `"swift"` (7 subdirs).
2. Update `_EXPECTED_BACKENDS` to include `"kotlin"`, `"swift"` (9 backends).
3. Update `_OPTIONAL_TOOLS` to include `"kotlinc"`, `"swiftc"`.
4. Update detail strings to show dynamic total (`len(counts)/len(_EXPECTED_KB_SUBDIRS)` and `len(registered)/len(_EXPECTED_BACKENDS)`).

## Verification
- `ruff check src/fuzzer_llm/backends/__init__.py src/fuzzer_llm/multilang_pipeline.py src/fuzzer_llm/cli/doctor_cmd.py`
- `pytest tests/test_backends.py tests/test_multilang_pipeline.py -q`
