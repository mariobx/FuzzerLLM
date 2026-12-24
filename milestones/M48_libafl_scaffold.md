# M48 — Extended LibAFL & AFL++ CmpLog Scaffold Generator

## Target File
`src/fuzzer_llm/export/libafl_scaffold.py`

## Requirements
Pure static text generators (zero target execution, zero cargo/gcc runs):
1. `render_afl_cmplog_sh(target_rel_path: str, target_name: str, *, language: str = "c") -> str`:
   - Emit `#!/usr/bin/env bash` static script template for compiling normal + CmpLog instrumented AFL++ binaries (`afl-clang-fast` / `afl-clang-fast++` with `AFL_LLVM_CMPLOG=1`) and running `afl-fuzz -i seeds/ -o findings/ -c ./<name>_cmplog -x fuzz.dict`.
2. `render_libafl_cargo_toml(crate_name: str, target_name: str) -> str`:
   - Static `Cargo.toml` template for a standalone LibAFL harness crate (`libafl = "0.15"`, `libafl_bolts = "0.15"`, `[[bin]] name = ...`).
3. `render_harness_manifest(target_id: str, language: str, engine: str, primary_file: str, *, extra_files: list[str] | None = None, oracle_mode: str = "auto") -> dict[str, Any]`:
   - Return structured manifest dict including `schema_version="1.0"`, `target_id`, `language`, `engine`, `primary_file`, `extra_files`, `oracle_mode`, `execution_mode="static_only"`.
