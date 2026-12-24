# M151: Extend `fuzzerllm evolve` to C/C++ (`libFuzzer+ASan+UBSan`)

## Goal
Extend `src/fuzzer_llm/cli/evolve_cmd.py` so `fuzzerllm evolve` works on **Python, C, and C++** bundles:
- Uses `fuzz_target.c` / `fuzz_target.cc` for C/C++ and `atheris_harness.py` for Python.
- Uses `_extract_code_block(text, language)` (extracting ```` ```c ```` / ```` ```cpp ```` / ```` ```python ````).
- Keeps `--g2fuzz-seeds` pure-stdlib Python seed synthesis inside zero-network `bwrap` for **all 3 languages** (G2FUZZ shines brightest on binary C parsers!).
- Validates C/C++ mutations through `check_fake_definitions` (`M148`) so evolved C harnesses cannot fake coverage by redefining the target!
- Strict Ruff `E,F,I,UP,B,SIM`.
