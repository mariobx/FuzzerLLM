# Rust Fuzzing: Panic, Oracles, and Pattern Safety

## 1. Error Handling vs. Panics
In fuzzing, a `panic!` is a bug (crash); a `Result::Err` is a valid input rejection.
- **Avoid:** `.unwrap()`, `.expect()`, or direct indexing `arr[i]` where `i` is fuzzed. These turn expected error paths into harness crashes.
- **Pattern:** Use `if let Ok(...)`, `match`, or the `?` operator within a function that returns `Result<(), Error>`.
- **Goal:** The fuzzer must explore `Err` branches to ensure they are reached via valid logic rather than crashing the process.

## 2. Oracle Patterns
### Differential Fuzzing
Compare two implementations of the same specification (e.g., a custom parser vs. `nom` or `serde`).
- `assert_eq!(impl_a.parse(data), impl_b.parse(data));`

### Round-trip (Property-based)
For codecs/parsers: `Input -> Parse -> Serialize -> Parse -> Original`.
- **Pattern:** `let parsed = Parser::parse(data)?; let serialized = parsed.to_string(); let re_parsed = Parser::parse(serialized.as_bytes())?; assert_eq!(parsed, re_parsed);`
- **Float Caveat:** Standard `assert_eq!` fails on `NaN != NaN`. Use epsilon comparisons or specialized crates (e.g., `approx`) for floating-point round-trips.

## 3. Stateful & Builder Fuzzing
Fuzzing complex APIs requires managing state and preventing resource exhaustion.
- **Arbitrary:** Use `#[derive(Arbitrary)]` on structs to generate structured sequences of operations.
- **Bounded Operations:** Prevent infinite loops or excessive execution time by capping the number of operations derived from fuzzed input.
  ```rust
  for op in operations.iter().take(MAX_OPS) { ... }
  ```
- **OOM Prevention:** Never use `Vec::with_capacity(fuzzed_u32)` without a strict upper bound. Unconstrained allocations lead to immediate OOM/DoS.

## 4. Unsafe, FFI, and Panic Boundaries
- **Unsafe/FFI:** Fuzzing `unsafe` blocks must focus on slice boundary integrity. Ensure `slice::from_raw_parts` uses lengths validated against the actual buffer size, not raw fuzzed integers.
- **`panic::catch_unwind`:** Use only when a library's panic is a known, non-critical behavior you wish to isolate to keep the fuzzer running.
- **CRITICAL:** `catch_unwind` **cannot** catch Undefined Behavior (UB). UB (e.g., buffer overflow, use-after-free) results in memory corruption or segmentation faults, which bypasses Rust's panic machinery entirely.

## 5. Common `cargo-fuzz` Pitfalls
- **Missing Derives:** Forgetting `#[derive(Arbitrary)]` on custom types used within the `fuzz_target!` closure.
- **Signature Mismatch:** The `fuzz_target!` macro expects a closure. When using `Arbitrary`, ensure the signature matches the generated type:
  ```rust
  fuzz_target!(|data: MyStruct| { ... });
  ```
- **Lifetime/Memory Leaks:** Avoid storing fuzzed data in `static` variables or global caches without a cleanup mechanism; this causes the fuzzer to crash due to memory exhaustion.
- **Allocation Spikes:** Large `Vec` or `String` allocations based on fuzzed `u32` values can trigger OOM. Always cap allocation sizes: `let size = fuzzed_val.min(MAX_ALLOWED_SIZE);`.
