# Go Fuzzing: Oracles and Pitfalls

## 1. Native Fuzzing Rules
Go fuzzing is defined via `func FuzzXxx(f *testing.F)`. The `f.Fuzz` callback signature is strictly limited to the following types:
- **Primitives:** `bool`, `byte`, `rune`, `int`, `int8`, `int16`, `int32`, `int64`, `uint`, `uint8`, `uint16`, `uint32`, `uint64`, `float32`, `float64`.
- **Slices/Strings:** `[]byte`, `string`.
- **Constraint:** You cannot pass structs, maps, or complex slices directly to `f.Fuzz`. You must fuzz a `[]byte` or `string` and manually deserialize it into your target structure.

## 2. Defining the Oracle
An oracle determines if a result is "correct." You must distinguish between valid error handling and actual crashes.

### Expected Error Rejection
If the target function returns an error because the input is malformed, this is **correct behavior**. Do not fail the test.
```go
f.Fuzz(func(t *testing.T, data []byte) {
    res, err := TargetFunction(data)
    if err != nil {
        return // Correctly rejected invalid input
    }
    // Proceed to property validation...
})
```

### Genuine Bugs (Target Failures)
The fuzzer is designed to catch:
- **Panics:** Nil pointer dereferences, index out of range, integer division by zero.
- **Data Races:** Detected by running `go test -fuzz=FuzzXxx -race`.
- **Non-determinism:** The same input yielding different results in different runs.
- **Resource Exhaustion:** Unbounded memory allocation (OOM) or infinite loops/recursion.

## 3. Common Oracle Patterns

### Round-trip Oracle
Validates that encoding and decoding are inverse operations: `Unmarshal(Marshal(x)) == x`.
- **`reflect.DeepEqual` Caveats:** 
    - **Nil vs. Empty:** `reflect.DeepEqual` treats `[]int(nil)` and `[]int{}` as **not equal**. Normalize slices before comparison.
    - **NaNs:** `NaN != NaN`. Use `math.IsNaN()` or specialized comparison logic for floats.

### Differential Oracle
Compares a new implementation against a "gold standard" (e.g., a legacy library or a highly-vetted reference implementation).
```go
out1 := NewParser(data)
out2 := LegacyParser(data)
if !reflect.DeepEqual(out1, out2) {
    t.Errorf("divergence detected")
}
```

## 4. Pitfalls and Best Practices

### Avoiding False Positives
- **Don't `t.Fatal` on errors:** Only use `t.Error` or `t.Fatal` when the logic is actually broken.
- **Input Constraints:** If the target has a maximum capacity (e.g., a 1MB limit), check `len(data)` at the start of the harness. This prevents the fuzzer from wasting cycles on inputs that are guaranteed to be rejected by the transport layer.
- **Recursion Depth:** For recursive parsers, implement a depth limit in the harness to prevent stack overflows that are artifacts of the test setup rather than the target.

### Runtime & Compile Pitfalls
- **Signature Mismatch:** The arguments in `f.Fuzz(func(t *testing.T, ...))` must match the types provided in `f.Add(...)`.
- **Shared Mutable State:** Fuzzing runs multiple workers in parallel. **Never** use global variables, shared caches, or package-level state without synchronization. This leads to non-deterministic "flaky" crashes.
- **Resource Leaks:** Every iteration must clean up. If you open a file or start a goroutine, ensure it is closed/stopped. Leaks will eventually trigger an OOM crash.
- **Seed Corpus:** The `testdata/fuzz/FuzzXxx` directory contains the corpus. These files use a specific Go-internal format; do not attempt to manually edit them as plain text unless you follow the exact encoding rules.
