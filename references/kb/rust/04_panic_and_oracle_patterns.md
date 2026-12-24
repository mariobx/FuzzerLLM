def get_file_content() -> str:
    """
    Returns the content for references/kb/rust/04_panic_and_oracle_patterns.md
    """
    return """# Rust Fuzzing: Panic, Oracles, and Pattern Safety

## 1. Error Handling vs. Panics
In fuzzing, a `panic!` is a failure. A `Result::Err` is a valid input rejection.
- **Avoid:** `.unwrap()`, `.expect()`, or `index[i]` where `i` is fuzzed.
- **Pattern:** Use `if let Ok(val) = ...` or `match`.
- **Goal:** The fuzzer should explore the `Err` paths to ensure they are handled gracefully without crashing the process.

## 2. Oracle Patterns
### Differential Fuzzing
Compare two implementations of the same logic (e.g., `my_parser` vs `nom_parser`).
- `assert_eq!(impl_a.parse(data), impl_b.parse(data));`

### Round-trip (Property-based)
For codecs/parsers: `Input -> Parse -> Serialize -> Parse -> Input`.
- **Pattern:** `let parsed = Parser::parse(data)?; let serialized = parsed.to_string(); let re_parsed = Parser::parse(serialized.as_bytes())?; assert_eq!(parsed, re_parsed);`
- **Float Caveat:** Use epsilon comparisons or specialized crates for `NaN`/`Inf` to avoid false positives in round-trips.

## 3. Stateful & Builder Fuzzing
Fuzzing complex APIs requires managing state and preventing resource exhaustion.
- **Arbitrary:** Use `#[derive(Arbitrary)]` on structs to generate complex sequences of operations.
- **Bounded Operations:** Never loop indefinitely on fuzzed input. Use a fixed limit:
  ```rust
  for op in operations.iter().take(MAX_OPS) { ... }
  ```
- **OOM Prevention:** Avoid `Vec::with_capacity(fuzzed_size)` if `fuzzed_size` is unconstrained. Use `take()` or check bounds.

## 4. Unsafe, FFI, and Panic Boundaries
- **Unsafe:** Fuzzing `unsafe` blocks must focus on slice boundaries and pointer validity. Ensure `slice::from_raw_parts` uses lengths derived from trusted sources, not raw fuzzed integers.
- **catch_unwind:** Use `std::panic::catch_unwind` *only* to prevent a panic in a library from crashing the fuzzer harness, allowing it to continue. 
- **Warning:** Never use `catch_unwind` to mask Undefined Behavior (UB). UB is not a panic; it is a silent corruption that `catch_unwind` cannot stop.

## 5. Common `cargo-fuzz` Pitfalls
- **Missing Derives:** Forgetting `#[derive(Arbitrary)]` on custom types used in `fuzz_target!`.
- **Signature Mismatch:** The `fuzz_target!` macro expects a closure taking `&[u8]`. If using `Arbitrary`, use:
  ```rust
  fuzz_target!(|data: MyStruct| { ... });
  ```
- **Lifetime Leaks:** Avoid storing fuzzed data in global `static` variables without proper cleanup, as this leads to memory exhaustion.
- **Allocation Spikes:** Large `Vec` or `String` allocations based on fuzzed `u32` values can trigger OOM before the fuzzer finds a real bug. Always cap allocation sizes.
"""

if __name__ == "__main__":
    print(get_file_content())
