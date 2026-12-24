# M74 — Unit Tests for Kotlin & Swift Backends

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (2 disjoint files)

## Part A: `tests/test_kotlin_backend.py`
Test purely statically (zero target execution):
1. Scanner discovers `.kt`/`.kts` as `"kotlin"` and marks `*Test.kt` as test files.
2. CKG builder extracts `parseKeyValues` from Kotlin fixture with `untrusted` param shape.
3. `KotlinFuzzBackend` registered in `load_all_backends()`, `kb_subdir == "kotlin"`, KB loads `>= 3` docs.
4. Valid `HarnessSpec(language="kotlin", engine="jazzer-jvm", ...)` passes `validate_spec` and `run_static_checks` with `error_count == 0` (mock `shutil.which` returning `None` to verify `skipped_tool_missing`).
5. Rejects forbidden calls (`Runtime.getRuntime().exec`, `ProcessBuilder`, `System.exit`, `catch (e: Throwable) {}`).
6. Warns on force-unwrap `!!` and rejects broad `expected_errors=["Throwable"]`.
7. Flags unknown `data.consumeFake()` method.
8. Emits `FuzzTarget.kt`, `build.sh`, `run.sh`, and passes `validate_oss_fuzz_bundle` when OSS-Fuzz pack files are written.

## Part B: `tests/test_swift_backend.py`
Test purely statically (zero target execution):
1. Scanner discovers `.swift` as `"swift"` and marks `*Tests.swift` as test files.
2. CKG builder extracts `parseIni` from Swift fixture with `untrusted` param shape.
3. `SwiftFuzzBackend` registered in `load_all_backends()`, `kb_subdir == "swift"`, KB loads `>= 3` docs.
4. Valid `HarnessSpec(language="swift", engine="libfuzzer", ...)` passes `validate_spec` and `run_static_checks` with `error_count == 0` (mock `shutil.which` returning `None` to verify `skipped_tool_missing`).
5. Rejects forbidden calls (`Process(`, `try!`, `fatalError(`, `exit(`, empty `catch {}`).
6. Warns on force-unwrap `!` and rejects broad `expected_errors=["Error"]`.
7. Emits `FuzzTarget.swift`, `Package.swift`, `build.sh`, `run.sh`, and passes `validate_oss_fuzz_bundle` when OSS-Fuzz pack files are written.

## Verification
- `ruff check tests/test_kotlin_backend.py tests/test_swift_backend.py`
- `pytest tests/test_kotlin_backend.py tests/test_swift_backend.py -q`
