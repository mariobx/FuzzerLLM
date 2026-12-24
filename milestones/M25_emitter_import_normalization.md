# M25 — Emitter Import Normalization & Go/Rust Package Fixes

> Discovered during Round 2 live OSS benchmarks (`unsloth/ornith --disable-thinking`):
> 4/4 C/C++ targets (`jsmn_parse`, `jsmn_init`, `INIReader.GetBoolean`, `INIReader.Keys`) failed solely because `emitter.py` printed bare `extra_imports` tokens (`stdlib.h`, `string`, `vector`) verbatim instead of wrapping/deduplicating `#include <...>` / `#include "..."`.
> Audit of the other 3 non-Python emitters revealed the exact same bare-`extra_imports` flaw plus Go `import ( "." )` invalid import.

## Fixes (delegated to `coi` workers in isolated worktrees)
1. `src/fuzzer_llm/backends/c_cpp/emitter.py`:
   - Normalize `extra_imports`: keep `#include ...` intact; wrap C/C++ std headers (`stdlib.h`, `string.h`, `stdio.h`, `stdint.h`, `stddef.h`, `stdbool.h`, `limits.h`, `math.h`, `ctype.h`, `errno.h`, `assert.h`, `string`, `vector`, `cstddef`, `cstdint`, `cstdlib`, `cstring`, `cstdio`, `cmath`, `algorithm`, `memory`, `map`, `set`, `unordered_map`, `unordered_set`, `sstream`, `iostream`, `array`, `optional`, `variant`, `stdexcept`, `fuzzer/FuzzedDataProvider.h`, etc.) in `#include <...>`; wrap other relative header paths in `#include "..."`; deduplicate against already-emitted includes (and skip forbidden absolute/`..` paths from being rewritten).
2. `src/fuzzer_llm/backends/rust/emitter.py`:
   - Normalize `extra_imports`: if an entry does not start with `use `, `extern `, `mod `, `#`, `type `, `const `, `static `, or `//`, wrap as `use <entry>;` (adding trailing `;` if missing). Deduplicate against `use libfuzzer_sys::fuzz_target;` and `use <target_import>;`.
3. `src/fuzzer_llm/backends/go/emitter.py`:
   - Skip emitting `import "."` when `target_import_or_header` is `.` or `./...` (same package `_test`).
   - Normalize `extra_imports`: quote bare package paths (`bytes` -> `"bytes"`), preserve already-quoted or aliased imports (`foo "pkg/foo"`), deduplicate against `"testing"` and target import.
4. `src/fuzzer_llm/backends/js_ts/emitter.py`:
   - Normalize `extra_imports`: preserve lines already containing `require(` or starting with `import `; skip bare unquoted module names or convert `@jazzer.js/core` to the proper `FuzzedDataProvider` import/require cleanly; deduplicate.
5. `tests/test_emitter_normalization.py`:
   - Unit tests verifying clean valid output for bare `extra_imports` across C, C++, Rust, Go, JS, and TS, plus deduplication and Go `.` package handling.
