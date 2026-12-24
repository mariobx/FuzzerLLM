# Rust `cargo-fuzz` Rules

## Required Boilerplate
```rust
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // call target safely
});
```
- Always include `#![no_main]` and `use libfuzzer_sys::fuzz_target;`.
- For structured fuzzing, use `arbitrary::Arbitrary` (`fuzz_target!(|input: MyInput| { ... });`).

## Safety & Anti-Cheat Rules
- Never use `std::process::Command`, `std::fs::remove_dir_all`, `std::fs::remove_file`, or `std::env::set_var`.
- Never swallow panics with `std::panic::catch_unwind` returning `Ok`/`()` silently.
- Avoid `unsafe` blocks unless the target's public API genuinely requires raw pointers (and justify invariants if used).
- Return early on `Err(...)` from `Arbitrary` construction or expected target parse errors instead of calling `.unwrap()`.
- **CRITICAL:** Never execute `cargo check`, `cargo build`, or `cargo test` on untrusted target crates during static generation because `build.rs` and proc-macros execute arbitrary code at compile time.
- Emit `build.sh` and `run.sh` (`cargo fuzz run fuzz_target -- -max_total_time=60`) for the user to run inside an isolated sandbox.
