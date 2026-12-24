# M150: JS/TS (`node`) & Rust (`rustc`) Sandboxed Smoke Adapters

## Goal
Extend `src/fuzzer_llm/verification/smoke_runner.py` (and `verify_cmd.py` `_detect_bundle_language`) to verify:
- **JS (`fuzz_target.js`):** execute `module.exports.fuzz(Buffer.from(...))` over all `seeds/` inside zero-network `bwrap` using `/usr/bin/node` (strict `RLIMIT_AS`/`timeout`, zero npm/network!). Classifies clean pass, `SyntaxError`/missing export (`compile_error`), or thrown target crash (`crash_candidate`).
- **Rust (`fuzz_target.rs`):** detect `fuzz_target.rs` / `fuzz/fuzz_targets/*.rs` and run syntax/AST check inside `bwrap` using `rustc --edition 2021 --crate-type lib` (no `build.rs` or network exec!).

## Constraints
- Never run without explicit `--dangerously-execute-created-code` + `bwrap` / container sandbox.
- Strict Ruff `E,F,I,UP,B,SIM`.
