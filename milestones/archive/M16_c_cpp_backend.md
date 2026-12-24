# M16 — C and C++ Backend (`libFuzzer` / `AFL++` + ASan/UBSan)

> **Read `milestones/INDEX.md`, `M14`, and `M15` first.** Follow the exact module structure established in `backends/python/`.

## 1. Dependencies & Goal
- **Depends on:** `M15`.
- **Goal:** Create `src/fuzzer_llm/backends/c_cpp/` providing:
  - `CFuzzBackend` (`language = "c"`, `supported_engines = ("libfuzzer", "aflpp")`, `default_engine = "libfuzzer"`, `kb_subdir = "c_cpp"`)
  - `CppFuzzBackend` (`language = "cpp"`, `supported_engines = ("libfuzzer", "aflpp")`, `default_engine = "libfuzzer"`, `kb_subdir = "c_cpp"`)
  - Offline KB under `references/kb/c_cpp/` (concise rules + working examples for libFuzzer, `FuzzedDataProvider.h`, ASan/UBSan, and AFL++ persistent mode).

## 2. Hard Bans
- **NEVER link or execute** any C/C++ code or generated binary.
- **NEVER run `cmake`, `make`, `ninja`, or target build scripts.**
- **NEVER pass `-fplugin`, `--load-plugin`, or arbitrary target flags** to `clang` / `clang++`.
- **ONLY `clang -fsyntax-only` / `clang++ -fsyntax-only`** (optional, skipped if missing).

## 3. Exact `allowed_api_methods` (16 Methods Directly From LLVM `/usr/lib/clang/23/include/fuzzer/FuzzedDataProvider.h`)
For **C++** (`FuzzedDataProvider`):
```python
CPP_VALID_FDP_METHODS: frozenset[str] = frozenset({
    "ConsumeBool",
    "ConsumeBytes",
    "ConsumeBytesAsString",
    "ConsumeBytesWithTerminator",
    "ConsumeData",
    "ConsumeEnum",
    "ConsumeFloatingPoint",
    "ConsumeFloatingPointInRange",
    "ConsumeIntegral",
    "ConsumeIntegralInRange",
    "ConsumeProbability",
    "ConsumeRandomLengthString",
    "ConsumeRemainingBytes",
    "ConsumeRemainingBytesAsString",
    "PickValueInArray",
    "remaining_bytes",
})
```
For **C**: raw `extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)` (`allowed_api_methods = frozenset()` — no C++ headers!).

## 4. Exact Anti-Cheat & Safety Rules (`validator.py`)
1. `tree_sitter_parse`: parse emitted `.c` or `.cc` with `tree-sitter-c` / `tree-sitter-cpp`; zero `ERROR` / `MISSING` syntax nodes.
2. `entrypoint_present`: C uses `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`; C++ uses `extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`. Must return `0`.
3. `forbidden_construct`: block `system(`, `popen(`, `execv(`, `execve(`, `execl(`, `fork(`, `dlopen(`, `remove(`, `unlink(`, `mktemp(`.
4. `forbidden_include`: block absolute paths (`#include "/..."`) and parent traversals outside target header dir (`#include "../../../etc/passwd"`).
5. `invalid_fdp_method` (C++ only): any `.method(...)` call on `fdp`/`provider` not in `CPP_VALID_FDP_METHODS`.
6. `target_not_called`: `spec.target_callable` must appear in a call expression inside `LLVMFuzzerTestOneInput` or helper.
7. `catch_all_swallow` (C++ only): flag/reject `catch (...) {}` empty catch block swallowing crashes/exceptions (unless explicitly documented warning for expected parser throws).
8. `null_termination_warning` (C only, `severity="warning"`): warn if `data` is cast directly to `const char *` or passed to `strlen`/`strcmp`/`strtol` without copying into a null-terminated buffer (`size + 1`).
9. `missing_size_guard` (C only, `severity="warning"`): warn if `data` is indexed directly without checking `size`.
10. `input_ignored`: fail if neither `data` nor `size` (or `provider`/`fdp`) is referenced inside `LLVMFuzzerTestOneInput`.

## 5. Static Check Chain (`run_static_checks`)
1. `tree_sitter_parse` (`builtin`, always runs).
2. `c_cpp_anti_cheat` (`builtin`, always runs).
3. `clang_fsyntax_only` (optional, `shutil.which("clang")` for C or `shutil.which("clang++")` for C++):
   - Args (EXACT, NO `-o`, NO linking):
     - C: `["clang", "-fsyntax-only", "-std=c11", "-Wall", "-Wextra", "-fno-color-diagnostics", "-I", str(src_dir), str(harness_path)]`
     - C++: `["clang++", "-fsyntax-only", "-std=c++17", "-Wall", "-Wextra", "-fno-color-diagnostics", "-I", str(src_dir), str(harness_path)]`
   - Timeout: `15` seconds, empty stdin, minimal env.
   - Note: missing target third-party headers (`fatal error: 'foo.h' file not found`) are classified as `severity="warning"` (`external_header_missing`) rather than hard harness defect when `src_dir` lacks generated/vendored headers; real syntax/type errors in the harness file itself fail!

## 6. Exact Emitted Files
- `fuzz_target.c` (C) or `fuzz_target.cc` (C++).
- `CMakeLists.txt`: minimal standalone libFuzzer + ASan/UBSan template (`-fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1`) with placeholder `<TARGET_LIB>` documented clearly for the user to link their own library externally.
- `build.sh` (`chmod 0o755`):
  - `libfuzzer`: `clang`/`clang++` command with `-fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1 -I"${SRC_DIR}" fuzz_target.{c,cc} ...`.
  - `aflpp`: `afl-clang-fast`/`afl-clang-fast++` persistent-mode note + standalone driver wrapper (`AFL_FUZZ_LOOP`).
- `run.sh` (`chmod 0o755`):
  - `libfuzzer`: `ASAN_OPTIONS=detect_leaks=1:symbolize=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./fuzz_target -max_len=<N> -timeout=10 -dict=fuzz.dict -artifact_prefix=crashes/ seeds/`.
  - `aflpp`: `afl-fuzz -i seeds -o findings -x fuzz.dict -- ./fuzz_target`.

## 7. Files to Create
- `references/kb/c_cpp/01_libfuzzer_rules.md`
- `references/kb/c_cpp/02_fdp_cpp_reference.md`
- `references/kb/c_cpp/03_aflpp_notes.md`
- `references/kb/c_cpp/04_c_parser_example.c`
- `references/kb/c_cpp/05_cpp_fdp_example.cc`
- `src/fuzzer_llm/backends/c_cpp/{__init__,backend,validator,emitter}.py`
- `tests/test_c_cpp_backend.py` (cover C + C++, both `libfuzzer` and `aflpp`, all 10 rules, byte-identical output, missing-header warning handling, and `clang -fsyntax-only` tested gracefully when `shutil.which("clang")` exists).

## 8. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_c_cpp_backend.py -q
```
