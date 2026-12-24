# M27 — Brace-Aware Go Seed Arity, Rust `Unstructured` Check & C++ Repo Header Search

> Discovered during Round 4 audit (`11/14` GOLD, `7/14` first-pass 0-repair):
> 1. `src/fuzzer_llm/backends/go/validator.py:181`: `args_str.split(",")` counts commas inside `[]byte{0x01, 0x02, ...}` as extra `f.Add` arguments (false-positive `seed_arity_match`).
> 2. `src/fuzzer_llm/backends/rust/validator.py`: missed undeclared `&mut u` when `Unstructured::new(` was omitted (`VersionReq.parse`).
> 3. `src/fuzzer_llm/backends/c_cpp/backend.py`: when LLM shortened `"cpp/INIReader.h"` to `"INIReader.h"`, `(src_dir / "INIReader.h")` missed the repo subdir and `clang++` fell back to `/usr/include/INIReader.h`.
