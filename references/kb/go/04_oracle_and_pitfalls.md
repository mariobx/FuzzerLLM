def write_file():
    content = """# Go Fuzzing: Oracles and Pitfalls

## 1. Native Fuzzing Rules
Go fuzzing uses `func FuzzXxx(f *testing.F)`. The `f.Fuzz` function accepts only specific types:
- **Primitive types:** `bool`, `byte`, `rune`, `int`, `int8`...`int64`, `uint`, `uint8`...`uint64`, `float32`, `float64`.
- **Composite types:** `[]byte`, `string`.
- **Note:** You cannot fuzz structs, maps, or slices of complex types directly. Use `[]byte` and unmarshal/parse into target types.

## 2. Defining the Oracle (What is a "Bug"?)
A fuzz test must distinguish between "expected error rejection" and "genuine bugs."

### Expected Rejection (Do NOT fail)
If the input is invalid and the function returns an error, the test should pass:
```go
func FuzzParser(f *testing.F) {
    f.Fuzz(func(t *testing.T, data []byte) {
        obj, err := Parse(data)
        if err != nil {
            return // Valid rejection: the parser correctly identified bad input
        }
        // ... proceed to property testing
    })
}
```

### Genuine Bugs (The Fuzzer should catch these)
- **Panics:** Nil pointer dereferences, slice bounds out of range, integer division by zero.
- **Data Races:** Detected by running `go test -fuzz=FuzzXxx -race`.
- **Non-determinism:** The same input producing different outputs across iterations.
- **Resource Exhaustion:** OOM (Out of Memory) or unbounded recursion/allocation.

## 3. Common Oracle Patterns

### Round-trip Oracle
Ensures `Marshal(Unmarshal(x)) == x`.
*Caveat:* Be careful with `reflect.DeepEqual`. It treats `[]int(nil)` and `[]int{}` as different. Use a custom comparison or normalize slices.

### Differential Oracle
Compare the output of a new implementation against a "gold standard" (e.g., a slow but proven library).
```go
res1 := NewImplementation(data)
res2 := LegacyImplementation(data)
if !reflect.DeepEqual(res1, res2) {
    t.Errorf("mismatch: %v != %v", res1, res2)
}
```

## 4. Avoiding False Positives & Harness Pitfalls

### Harness Stability
- **Never call `t.Fatal` on valid input rejection.** This stops the fuzzer prematurely.
- **Cap Input Size:** If the target has a maximum document size, check `len(data)` early to avoid unnecessary OOMs in the harness.
- **Limit Recursion:** If testing recursive structures, ensure the harness doesn't trigger stack overflows that aren't bugs in the target.

### Runtime Pitfalls
- **Signature Mismatch:** `f.Fuzz` arguments must exactly match the types provided in `f.Add(...)`.
- **Shared Mutable State:** Fuzz iterations run in parallel. Avoid global variables or shared caches; they cause non-deterministic failures and data races.
- **Leaking Resources:** Ensure every iteration closes files, stops goroutines, or clears buffers. Leaks will eventually cause the fuzzer to crash via OOM.
- **Seed Format:** Seed corpus is stored in `testdata/fuzz/FuzzXxx`. Manual edits to these files must follow the Go-specific binary format.
"""
    with open("references/kb/go/04_oracle_and_pitfalls.md", "w", encoding="utf-8") as f:
        f.write(content)

if __name__ == "__main__":
    write_file()
