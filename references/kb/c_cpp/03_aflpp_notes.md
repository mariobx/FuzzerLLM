# AFL++ Notes (C/C++)

## Compiling
```sh
afl-clang-fast   -fsanitize=address,undefined -g -O1 -I"$SRC_DIR" fuzz_target.c  -o fuzz_target
afl-clang-fast++ -fsanitize=address,undefined -g -O1 -I"$SRC_DIR" fuzz_target.cc -o fuzz_target
```
- Prefer `afl-clang-fast` / `afl-clang-fast++` (or `afl-clang-lto` when LTO is available).
- For `LLVMFuzzerTestOneInput` harnesses, AFL++ provides a driver (`-fsanitize=fuzzer` with `afl-clang-fast`, or link `libAFLDriver.a`) that runs the harness in persistent mode automatically.

## Persistent Mode
When using a standalone `main()` driver with AFL++:
```c
__AFL_FUZZ_INIT();

int main(void) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
    __AFL_INIT();
#endif
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(10000)) {
        int len = __AFL_FUZZ_TESTCASE_LEN;
        LLVMFuzzerTestOneInput(buf, (size_t)len);
    }
    return 0;
}
```
- Reset global/mutable state between iterations to keep runs deterministic and leak-free.
- ASan and UBSan can be enabled with AFL++ persistent mode (`AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast ...`).

## Running
```sh
afl-fuzz -i seeds -o findings -x fuzz.dict -- ./fuzz_target
```
- `-i seeds` — initial seed corpus directory.
- `-o findings` — output directory for queue and crashes.
- `-x fuzz.dict` — optional token dictionary generated alongside the harness.
- Add `@@` only if the harness reads input from a file path instead of stdin / `__AFL_FUZZ_TESTCASE_BUF`.
