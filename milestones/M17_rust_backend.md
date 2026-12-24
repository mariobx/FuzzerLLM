# M17 — Rust Backend (`cargo-fuzz` / `arbitrary` + `LibAFL` Option)

> **Read `milestones/INDEX.md`, `M14`, and `M15` first.** CRITICAL SECURITY RULE: Rust's `cargo check` and `cargo build` execute arbitrary code inside `build.rs` and proc-macros! Therefore this backend MUST rely on pure `tree-sitter-rust` + AST anti-cheat checks and **NEVER** invoke `cargo` or `rustc` on a target crate.

## 1. Dependencies & Goal
- **Depends on:** `M15`.
- **Goal:** Create `src/fuzzer_llm/backends/rust/` implementing `RustFuzzBackend` (`language = "rust"`, `supported_engines = ("cargo-fuzz", "libafl")`, `default_engine = "cargo-fuzz"`, `kb_subdir = "rust"`), plus offline KB under `references/kb/rust/`.

## 2. Hard Bans
- **NEVER run `cargo check`, `cargo build`, `cargo test`, `cargo fuzz`, or `rustc`** on generated targets or target repos (`build.rs` and proc-macros execute arbitrary code!).
- **NO `unsafe`** inside emitted harness unless `symbol.has_unsafe` is `True` (and even then emit a `warning` for manual review!).
- **NO `std::process::Command`**, no filesystem destructive ops (`remove_dir_all`, `remove_file`), no `std::panic::catch_unwind` swallowing panics.

## 3. Exact `allowed_api_methods` (Rust `arbitrary` + `fuzz_target!`)
```python
RUST_ALLOWED_API: frozenset[str] = frozenset({
    "fuzz_target",
    "Arbitrary",
    "Unstructured",
    "arbitrary",
    "int_in_range",
    "choose",
    "bytes",
    "bytes_raw",
    "arbitrary_len",
    "arbitrary_iter",
    "ratio",
    "is_empty",
    "len",
})
```
*(Emitted harnesses default to typed `#[derive(Arbitrary, Debug)] struct FuzzInput { ... }` or raw `data: &[u8]` inside `fuzz_target!(|data: &[u8]| { ... });`.)*

## 4. Exact Anti-Cheat Rules (`validator.py`)
1. `tree_sitter_parse`: parse emitted `.rs` with `tree-sitter-rust`; zero `ERROR` / `MISSING` nodes.
2. `entrypoint_present`: contains `fuzz_target!(|...| { ... });` (for `cargo-fuzz`) or `pub fn fuzz_one(input: &[u8])` (for `libafl` scaffold).
3. `forbidden_construct`: block `std::process::Command`, `Command::new`, `std::fs::remove_dir_all`, `std::fs::remove_file`, `std::env::set_var`, `std::ptr::read_volatile` abuse.
4. `swallowed_panic`: block `catch_unwind` (unless explicitly paired with re-panic — default reject!).
5. `unsafe_in_harness`: error if `unsafe {` appears when `symbol.has_unsafe` is `False`; warning if `True`.
6. `target_not_called`: `spec.target_callable` must appear in a call expression inside the fuzz closure.
7. `input_ignored`: fail if the closure parameter (`data` or `input`) is named `_` or never referenced.
8. `forbidden_expect_in_target_setup`: warn on `.unwrap()`/`.expect()` when decoding untrusted bytes manually (suggest early `return` on `Err` for parser APIs so fuzzer explores valid paths instead of stopping at input-decoding errors!).
9. `no_main_fn`: `cargo-fuzz` harness must declare `#![no_main]` and `use libfuzzer_sys::fuzz_target;`.

## 5. Static Check Chain (`run_static_checks`)
1. `tree_sitter_parse` (`builtin`, always runs).
2. `rust_anti_cheat` (`builtin`, always runs).
3. `rust_cargo_toml_parse` (`builtin`): validate emitted `fuzz/Cargo.toml` parses cleanly with stdlib `tomllib.loads(...)`!
4. `rust_build_rs_safety_note` (`builtin`): record `status="skipped_tool_missing"`, `note="cargo/rustc intentionally skipped to prevent build.rs and proc-macro execution; run build.sh in an isolated sandbox."`.

## 6. Exact Emitted Files
- **`cargo-fuzz` (default):**
  - `fuzz/fuzz_targets/<slug>.rs` (`#![no_main]`, `use libfuzzer_sys::fuzz_target;`, optional `use arbitrary::{Arbitrary, Unstructured};`, target call body).
  - `fuzz/Cargo.toml` (with `[package.metadata] cargo-fuzz = true`, `libfuzzer-sys = "0.4"`, `arbitrary = { version = "1", features = ["derive"] }`, relative path dep to target crate documented cleanly, `[[bin]] name = "<slug>"`).
  - `build.sh` (`chmod 0o755`): prints reminder to review crate `build.rs` and run in sandbox, then runs `cargo +nightly fuzz build <slug>`.
  - `run.sh` (`chmod 0o755`): runs `cargo +nightly fuzz run <slug> seeds/ -- -max_len=<N> -timeout=10 -dict=fuzz.dict`.
- **`libafl` scaffold (`--engine libafl`):**
  - `fuzz/src/main.rs` (minimal standalone LibAFL in-process executor template with `// TODO: confirm LibAFL version in isolated sandbox`).
  - `fuzz/Cargo.toml` + `build.sh` + `run.sh`.

## 7. Files to Create
- `references/kb/rust/01_cargo_fuzz_rules.md`
- `references/kb/rust/02_arbitrary_patterns.md`
- `references/kb/rust/03_parser_example.rs`
- `src/fuzzer_llm/backends/rust/{__init__,backend,validator,emitter}.py`
- `tests/test_rust_backend.py` (all 9 rules, `tomllib` Cargo.toml check, zero `subprocess` calls to `cargo`/`rustc`, byte-identical output, both `cargo-fuzz` and `libafl`).

## 8. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_rust_backend.py -q
! grep -rnE "subprocess\.(run|Popen|check_call).*cargo|rustc" src/fuzzer_llm/backends/rust/
```
