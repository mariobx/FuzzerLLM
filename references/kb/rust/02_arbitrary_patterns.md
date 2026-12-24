# Rust `arbitrary::Unstructured` & `Arbitrary` Patterns

## Derive Pattern
```rust
use arbitrary::Arbitrary;

#[derive(Arbitrary, Debug)]
struct PacketInput {
    version: u8,
    payload: Vec<u8>,
}
```

## Core `Unstructured` Methods
- `Unstructured::new(data)` — wraps raw `&[u8]` bytes from libFuzzer.
- `u.int_in_range(min..=max)` — generates a bounded integer without modulo bias.
- `u.choose(&items)` — picks one element from a non-empty slice.
- `u.bytes(len)` — consumes exactly `len` bytes.
- `u.bytes_raw(len)` — consumes raw bytes without length prefixing.
- `u.arbitrary_len::<T>()` — computes a feasible collection length bounded by remaining input bytes.
- `u.arbitrary_iter::<T>()` — yields an iterator of `Result<T, arbitrary::Error>`.
- `u.ratio(numerator, denominator)` — returns a `bool` with probability `numerator / denominator`.

## Error Handling
Always return early on `Err(_)` when extracting structured input:
```rust
let Ok(val) = u.int_in_range(0..=100) else {
    return;
};
```
Never call `.unwrap()` on `Unstructured` methods (short inputs are normal during fuzzing).
