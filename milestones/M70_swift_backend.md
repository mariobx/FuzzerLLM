# M70 — Swift (libFuzzer) Static Backend (`src/fuzzer_llm/backends/swift/`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (disjoint files)
- **Files:**
  - `src/fuzzer_llm/backends/swift/__init__.py`
  - `src/fuzzer_llm/backends/swift/validator.py`
  - `src/fuzzer_llm/backends/swift/emitter.py`
  - `src/fuzzer_llm/backends/swift/backend.py`

## Exact Specifications

### `validator.py`
- Export `SWIFT_ALLOWED_API_METHODS: frozenset[str]` with safe libFuzzer/Swift buffer APIs:
  `UnsafeBufferPointer`, `UnsafeRawBufferPointer`, `Data`, `String`, `withUnsafeBytes`, `withUnsafeBufferPointer`, `load`, `count`, `isEmpty`, `prefix`, `suffix`, `dropFirst`.
- Forbidden patterns (severity `"error"`):
  - `Process(`, `system(`, `popen(`, `execv`, `FileManager.default.removeItem`, `unlink(`, `exit(`, `sleep(`, `try!`, `fatalError(`, `preconditionFailure(`, empty `catch {}` / `catch _ {}`.
- Warning patterns (severity `"warning"`):
  - Force unwrap (heuristic: identifier/closing-paren followed by `!` not part of `!=` or `!==`, after stripping strings and comments).
  - Using `UnsafeBufferPointer(start: data, count: size)` without a `size > 0` or `guard size` check.
- Required checks in `validate_swift_code(spec, code)`:
  - `spec_fields`: verify `spec.language == "swift"`, `spec.harness_body.strip()`, narrow `expected_errors` (reject bare `Error`, `NSError`, `Any`).
  - `swift_syntax`: pure-Python balanced delimiter check (`{}` `()` `[]` ignoring strings and `//` / `/* */` comments) + verify `@_cdecl("LLVMFuzzerTestOneInput")`, `func LLVMFuzzerTestOneInput`, and `return 0` exist.
  - `forbidden_patterns`: flag all forbidden calls.
  - `target_call`: check bare callable name (`spec.target_callable.split(".")[-1]`) appears in emitted code.
  - `assertions`: detect `assert(`, `precondition(`, `guard `, `if ` + `fatalError`? (No, `fatalError` is forbidden — use `assert(`/`precondition(`/`trap` or check equality mismatch!)
- Export `validate_swift_spec(spec: HarnessSpec) -> StaticAuditReport` and `validate_swift_code(spec: HarnessSpec, code: str) -> StaticAuditReport`.

### `emitter.py`
- Export `emit_swift_files(spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]) -> list[EmittedFile]`.
- Emit:
  1. `FuzzTarget.swift`:
     - `import Foundation`
     - `import <module>` (from `spec.target_import_or_header` if non-empty, sanitized to valid Swift module name)
     - Any `spec.extra_imports` (normalized with `import ` prefix, skipping `..` or `/` paths)
     - Optional `spec.helper_code`
     - `@_cdecl("LLVMFuzzerTestOneInput")`
       `public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {`
       `    guard size > 0 else { return 0 }`
       `    <indented harness_body>`
       `    return 0`
       `}`
  2. `Package.swift`:
     - Minimal `.executableTarget` referencing `FuzzTarget.swift` (Swift tools version `5.9`).
  3. `build.sh` (`executable=True`):
     - Official OSS-Fuzz Swift pattern: `precompile_swift`, `swift build -c release $SWIFTFLAGS`, copy binary to `$OUT/<target_name>`, zero hardcoded `-fsanitize=`.
  4. `run.sh` (`executable=True`):
     - Informational command for running the built libFuzzer binary externally.

### `backend.py`
- Class `SwiftFuzzBackend` implementing `LanguageBackend`:
  - `language: LanguageId = "swift"`
  - `supported_engines: tuple[str, ...] = ("libfuzzer",)`
  - `default_engine: str = "libfuzzer"`
  - `kb_subdir: str = "swift"`
  - `allowed_api_methods: frozenset[str] = SWIFT_ALLOWED_API_METHODS`
  - `doctor_checks()`: pure-Python parser `"ok"` + optional `swiftc` (`shutil.which("swiftc")`).
  - `run_static_checks(...)`: run `validate_swift_code`, plus optional `swiftc -frontend -parse <file>` ONLY if `shutil.which("swiftc")` exists (else `skipped_tool_missing`).
  - Call `register_backend(SwiftFuzzBackend())` at module bottom.

### `__init__.py`
- Export `SwiftFuzzBackend`.

## Verification
- `ruff check src/fuzzer_llm/backends/swift`
- Zero target execution inside `src/fuzzer_llm/backends/swift/`.
