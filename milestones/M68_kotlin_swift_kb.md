# M68 — Offline KB Packs for Kotlin (Jazzer JVM) & Swift (libFuzzer)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (2 disjoint directories)
- **Scope:** ONLY `references/kb/kotlin/` and `references/kb/swift/`.

## Part A: `references/kb/kotlin/`
Create 3 concise, high-signal markdown KB documents:
1. `01_jazzer_basics.md`:
   - `import com.code_intelligence.jazzer.api.FuzzedDataProvider`
   - Entrypoint inside `object` or `companion object`: `@JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider)`
   - Also mention raw byte entrypoint `@JvmStatic fun fuzzerTestOneInput(data: ByteArray)`
   - Real Jazzer `FuzzedDataProvider` methods: `consumeBoolean`, `consumeByte`, `consumeBytes`, `consumeChar`, `consumeCharNoSurrogates`, `consumeDouble`, `consumeFloat`, `consumeInt`, `consumeLong`, `consumeRemainingAsBytes`, `consumeRemainingAsString`, `consumeShort`, `consumeString`, `consumeAsciiString`, `pickValue`, `remainingBytes`.
   - Null-safety: avoid `!!`, catch narrow exceptions (`IllegalArgumentException`, `NumberFormatException`, `IndexOutOfBoundsException`, `NoSuchElementException`), never empty `catch (_: Exception) {}` or `catch (e: Throwable)`.
2. `02_oss_fuzz_jvm.md`:
   - Official Google OSS-Fuzz JVM project rules: `language: jvm`, `FROM gcr.io/oss-fuzz-base/base-builder-jvm`, `sanitizers: [address]`.
   - Wrapper script pattern in `$OUT/<TargetName>` launching `$this_dir/jazzer_driver --agent_path=$this_dir/jazzer_agent_deploy.jar --cp=... --target_class=...`.
   - Seed corpus `$OUT/<TargetName>_seed_corpus.zip` and dict `$OUT/<TargetName>.dict`.
   - Note: `compile_native_go_fuzzer` is Go-only, NOT for Kotlin.
3. `03_common_pitfalls.md`:
   - Avoid `Runtime.getRuntime().exec`, `ProcessBuilder`, `File.delete`, `System.exit`, `Thread.sleep`, unbounded allocations from `consumeInt()`.
   - Bound list/string sizes via `consumeInt(0, maxLen)` or `consumeString(maxLen)`.

## Part B: `references/kb/swift/`
Create 3 concise, high-signal markdown KB documents:
1. `01_libfuzzer_swift_basics.md`:
   - Entrypoint: `@_cdecl("LLVMFuzzerTestOneInput") public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt` returning `0`.
   - Guard `size > 0` before constructing `UnsafeBufferPointer(start: data, count: size)` and `Data(bytes: data, count: size)`.
   - UTF-8 decoding safely via `String(bytes: buffer, encoding: .utf8)`.
   - Bound loops/allocations and catch narrow `Error` cases cleanly (never empty `catch {}`).
2. `02_oss_fuzz_swift.md`:
   - Official Google OSS-Fuzz Swift rules: `language: swift`, `FROM gcr.io/oss-fuzz-base/base-builder-swift`, `precompile_swift`, `swift build -c release $SWIFTFLAGS`, copy executable to `$OUT/<target>`.
   - `Package.swift` `.executableTarget(name: ..., dependencies: [...])`.
   - Seed corpus `$OUT/<target>_seed_corpus.zip` and dict `$OUT/<target>.dict`.
3. `03_common_pitfalls.md`:
   - Avoid force unwraps (`!`), `try!`, `fatalError()`, `preconditionFailure()`, `exit()`, `Process()`, `FileManager.default.removeItem`, `sleep()`.
   - Always check `size` upper bound before converting raw bytes to large buffers or recursive parsers.

## Verification
- `python3 -c "from fuzzer_llm.kb.kb_loader import load_language_kb; assert len(load_language_kb('kotlin').documents) >= 3; assert len(load_language_kb('swift').documents) >= 3; print('OK')"`
