# libFuzzer C/C++ Harness Rules

## Entry point signature
```c
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);
```
- Must be `extern "C"` in C++ to avoid name mangling.
- Return `0` on success. Any non-zero return aborts the run (treated as a crash).

## Sanitizers (compile-time)
```sh
clang -fsanitize=fuzzer,address,undefined -g -O1 harness.c -o fuzz_target
```
- `fuzzer` — links libFuzzer.
- `address` (ASan) — stack/heap/overflow/use-after-free.
- `undefined` (UBSan) — signed overflow, out-of-bounds, misaligned access, etc.

## Data handling rules
- Always guard before reading: `if (Size < N) return 0;`.
- Treat `Data` as untrusted binary; never assume it is null-terminated.
- Copy into a buffer sized `Size + 1` and set `buf[Size] = '\0'` before passing to any `*str*`/`scanf`/`sscanf`/`strlen`-using API.

## Forbidden calls (harness must NOT do)
- No process/network/side effects: `system`, `popen`, `exec*`, `fork`, `dlopen`.
- No filesystem mutation: `remove`, `unlink`, `mktemp`.
- No absolute or parent-path includes: paths starting with `/` or containing `../`.
- Keep the target pure: read bytes, call the function under test, exit.

## Deterministic fuzzing (optional)
```sh
./fuzz_target -dict=fuzz.dict        # grammar / token dictionary
./fuzz_target -max_total_time=30     # stop after N seconds
```
