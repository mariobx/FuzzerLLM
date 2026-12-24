content = """# Swift LibFuzzer: Oracles and Traps

## 1. The Fuzzer Entry Point
The harness must be exported via `@_cdecl` to be visible to the C-based libFuzzer engine.

```swift
import Foundation

@_cdecl("LLVMFuzzerTestOneInput")
public func fuzzOneInput(_ data: UnsafePointer<UInt8>?, _ size: Int) -> Int32 {
    // 1. Guard against invalid inputs
    guard let data = data, size > 0 else { return 0 }
    
    // 2. Convert to safe Swift type immediately
    let buffer = Data(bytes: data, count: size)
    
    // 3. Execute target logic
    fuzzTarget(buffer)
    
    return 0
}
```

## 2. Error Rejection vs. Genuine Traps
A fuzzer's goal is to find **traps** (unrecoverable crashes), not **errors** (recoverable failures).

### Error Rejection (Expected)
If the target function `throws`, catch the error. A caught error is a "successful" rejection of invalid input.
```swift
do {
    try MyParser.parse(buffer)
} catch {
    // This is a valid rejection of malformed input. Do not crash.
    return 0 
}
```

### Genuine Traps (The Goal)
The fuzzer is looking for these unrecoverable states:
- **Force Unwraps**: `let x = optionalValue!`
- **Implicitly Unwrapped Optionals**: `var x: Int! = nil; print(x)`
- **Array Bounds**: `array[index]` where index is out of range.
- **Integer Overflow**: `let x = Int.max + 1` (in checked builds).
- **Preconditions**: `preconditionFailure()`, `assertionFailure()`, `fatalError()`.
- **Memory Errors**: Use-after-free or buffer overflows (detected via ASan).

## 3. Invariant Oracles
Use "Round-trip" testing to find logic bugs where data is corrupted but not crashed.

### Codable Round-trip
```swift
func fuzzTarget(_ data: Data) {
    guard let original = try? JSONDecoder().decode(MyModel.self, from: data) else { return }
    
    let encoded = try! JSONEncoder().encode(original)
    let decoded = try! JSONDecoder().decode(MyModel.self, from: encoded)
    
    // Oracle: Decoded must equal Original
    guard original == decoded else {
        fatalError("Round-trip invariant violated!")
    }
}
```
*Note: For floating point, use `isEqual(to:)` or check for `NaN` to avoid false positives.*

## 4. Avoiding False Positives & Harness Pitfalls
- **No Force Unwraps**: Never use `!` or `try!` on data derived from the fuzzer.
- **Memory Safety**: Do not retain the `UnsafePointer` past the function return. Copy it into a `Data` or `[UInt8]` object.
- **Resource Exhaustion**: Bound your loops and allocations. If the fuzzer provides a `size` that triggers a `1GB` allocation, it will hang the fuzzer.
- **Deterministic Execution**: Avoid using `Date()`, `UUID()`, or random number generators inside the target logic.

## 5. Build Configuration
### Sanitizers
Always compile with Address Sanitizer (ASan) to catch memory corruption that Swift's type system might miss.
```bash
swiftc -sanitize=address -sanitize=fuzzer -emit-library harness.swift -o libharness.dylib
```

### Common Pitfalls
- **Module Search Paths**: When fuzzing a local Swift Package, ensure `-I` or `-L` flags point to the correct build artifacts.
- **Foundation Differences**: `Foundation` behavior (especially `Data` and `JSON`) differs between Darwin (macOS) and Glibc (Linux). Test on the target OS.
- **Static vs Dynamic**: If your target depends on dynamic libraries, ensure the fuzzer executable can find them via `DYLD_LIBRARY_PATH`.
"""

with open("references/kb/swift/04_oracles_and_traps.md", "w", encoding="utf-8") as f:
    f.write(content)
