# M69 — Kotlin (Jazzer JVM) Static Backend (`src/fuzzer_llm/backends/kotlin/`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (1 file per worker or 2 disjoint parts)
- **Files:**
  - `src/fuzzer_llm/backends/kotlin/__init__.py`
  - `src/fuzzer_llm/backends/kotlin/validator.py`
  - `src/fuzzer_llm/backends/kotlin/emitter.py`
  - `src/fuzzer_llm/backends/kotlin/backend.py`

## Exact Specifications

### `validator.py`
- Export `KOTLIN_ALLOWED_FDP_METHODS: frozenset[str]` with the 16 Jazzer methods:
  `consumeBoolean`, `consumeByte`, `consumeBytes`, `consumeChar`, `consumeCharNoSurrogates`, `consumeDouble`, `consumeFloat`, `consumeInt`, `consumeLong`, `consumeRemainingAsBytes`, `consumeRemainingAsString`, `consumeShort`, `consumeString`, `consumeAsciiString`, `pickValue`, `remainingBytes`.
- Forbidden patterns (severity `"error"`):
  - `Runtime.getRuntime().exec`, `ProcessBuilder`, `System.exit`, `Thread.sleep`, `.deleteRecursively(`, `File(` with `.delete(`, broad `catch (_: Throwable)` / `catch (e: Throwable)` / empty `catch (...) {}`, and `catch (_: Exception) {}`.
- Warning patterns (severity `"warning"`):
  - Force non-null assertion `!!` (check regex `[^\s!]=?!!` carefully so strings/comments don't falsely trigger, or strip line comments first).
  - Unbounded `consumeInt()` without range check when used near `ByteArray(` / `Array(` / `repeat(`.
- Required checks in `validate_kotlin_code(spec, code)`:
  - `spec_fields`: verify `spec.language == "kotlin"`, `spec.harness_body.strip()`, narrow `expected_errors` (reject `Exception`, `Throwable`, `Error`, `RuntimeException` as too broad).
  - `kotlin_syntax`: pure-Python balanced delimiter check (`{}` `()` `[]` ignoring strings and `//` / `/* */` comments) + verify `@JvmStatic` and `fun fuzzerTestOneInput` exist in emitted code.
  - `fdp_methods`: extract `data.consume*` / `data.pickValue` / `data.remainingBytes` calls and flag unknown methods not in `KOTLIN_ALLOWED_FDP_METHODS`.
  - `forbidden_patterns`: flag all forbidden calls.
  - `target_call`: check bare callable name (`spec.target_callable.split(".")[-1]`) appears in emitted code.
  - `assertions`: detect `require(`, `check(`, `assert(`, `if (` + `throw `.
- Export `validate_kotlin_spec(spec: HarnessSpec) -> StaticAuditReport` and `validate_kotlin_code(spec: HarnessSpec, code: str) -> StaticAuditReport`.
- Always use `StaticAuditReport`, `StaticCheckStep`, `ValidationIssue` from `fuzzer_llm.ir.static_checks`!

### `emitter.py`
- Export `emit_kotlin_files(spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]) -> list[EmittedFile]`.
- Determine target object class name from `spec.target_id` sanitized (e.g. `FuzzTarget` or `Fuzz<PascalName>`).
- Emit:
  1. `FuzzTarget.kt` (or `<ClassName>.kt`):
     - `import com.code_intelligence.jazzer.api.FuzzedDataProvider`
     - `import <spec.target_import_or_header>` (if non-empty and not `.`)
     - Any `spec.extra_imports` (normalized with `import ` prefix, skipping `..` or `/` paths)
     - Optional `spec.helper_code`
     - `object <ClassName> { @JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider) { <indented harness_body> } }`
  2. `build.sh` (`executable=True`):
     - Official OSS-Fuzz JVM pattern with `kotlinc` + `jazzer_driver` wrapper script writing to `$OUT/<ClassName>`.
     - Zero `-fsanitize=` hardcoding!
  3. `run.sh` (`executable=True`):
     - Informational non-executing command showing how to run `jazzer_driver --cp=... --target_class=<ClassName>`.

### `backend.py`
- Class `KotlinFuzzBackend` implementing `LanguageBackend`:
  - `language: LanguageId = "kotlin"`
  - `supported_engines: tuple[str, ...] = ("jazzer-jvm",)`
  - `default_engine: str = "jazzer-jvm"`
  - `kb_subdir: str = "kotlin"`
  - `allowed_api_methods: frozenset[str] = KOTLIN_ALLOWED_FDP_METHODS`
  - `doctor_checks()`: report pure-Python parser `"ok"` + optional `kotlinc` (`shutil.which("kotlinc")`).
  - `run_static_checks(...)`: run `validate_kotlin_code`, plus optional `kotlinc` syntax check ONLY if `shutil.which("kotlinc")` exists (else `StaticCheckStep(name="kotlinc_syntax_only", status="skipped_tool_missing", tool_used="kotlinc")`).
  - Call `register_backend(KotlinFuzzBackend())` at module bottom.

### `__init__.py`
- Export `KotlinFuzzBackend`.

## Verification
- `ruff check src/fuzzer_llm/backends/kotlin`
- Zero target execution inside `src/fuzzer_llm/backends/kotlin/`.
