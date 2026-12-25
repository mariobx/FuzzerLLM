# Swift LibFuzzer: Oracles and Traps

## 1. The Fuzzer Entry Point
The harness must be exported via `@_cdecl` to be visible to the C-based libFuzzer engine. You must guard against null pointers and zero-length inputs to prevent immediate segmentation faults.

```swift
import Foundation

@_cdecl("LLVMFuzzerTestOneInput")
public func fuzzOneInput(_ data: UnsafePointer<UInt8>?, _ size: Int) -> Int32 {
    // Guard against invalid inputs
    guard let data = data, size > 0 else { return 0 }
    
    // Copy UnsafePointer to a safe Swift type immediately.
    // Do NOT retain the pointer or access it after this function returns.
    let buffer = Data(bytes: data, count: size)
    
    fuzzTarget(buffer)
    return 0
}
```

## 2. Error Rejection vs. Genuine Traps
A fuzzer's goal is to find **traps** (unrecoverable crashes), not **errors** (recoverable failures).

### Error Rejection (Expected)
If the target function `throws`, catch the error. A caught error is a "successful" rejection of malformed input.
```swift
do {
    try MyParser.parse(buffer)
} catch {
    // Valid rejection of malformed input. Return 0 to continue fuzzing.
    return 0 
}
```

### Genuine Traps (The Goal)
The fuzzer is looking for unrecoverable states that terminate the process:
- **Force Unwraps**: `let x = optionalValue!`
- **Implicitly Unwrapped Optionals**: `var x: Int! = nil; print(x)`
- **Array Bounds**: `array[index]` where index is out of range.
- **Integer Overflow**: `let x = Int.max + 1` (in checked builds).
- **Preconditions**: `fatalError()`, `preconditionFailure()`, `assertionFailure()`.
- **Memory Errors**: Use-after-free, buffer overflows, or heap corruption (detected via ASan/TSan).

## 3. Invariant Oracles
Use "Round-trip" testing to find logic bugs where data is corrupted but the program does not crash.

### Codable/Equatable Round-trip
```swift
func fuzzTarget(_ data: Data) {
    // 1. Decode input
    guard let original = try? JSONDecoder().decode(MyModel.self, from: data) else { return }
    
    // 2. Encode back to bytes
    guard let encoded = try? JSONEncoder().encode(original) else { return }
    
    // 3. Decode again
    guard let roundTripped = try? JSONDecoder().decode(MyModel.self, from: encoded) else {
        fatalError("Failed to re-decode encoded data")
    }
    
    // 4. Oracle: Original must equal Round-tripped
    // Note: For Floats, ensure NaN/Inf handling is consistent or use epsilon checks.
    guard original == roundTripped else {
        fatalError("Round-trip invariant violated: Data corruption detected")
    }
}
```

## 4. Avoiding False Positives & Harness Pitfalls
- **Never use `!` or `try!`**: Using force-unwraps on fuzzer-derived values creates "fake" crashes that aren't bugs in your logic, but bugs in your harness.
- **Bound Allocations**: If the fuzzer provides a `size` that triggers a massive allocation (e.g., `[UInt8](repeating: 0, count: size)`), it will cause an OOM (Out of Memory) hang. Always cap input-driven allocations.
- **Pointer Safety**: Always copy `UnsafeBufferPointer` into a Swift-managed type (`Data`, `[UInt8]`) before passing it to complex logic to avoid lifetime issues.
- **Deterministic Execution**: Avoid `Date()`, `UUID()`, or `arc4random()` in the target logic; they introduce non-determinism that makes crashes hard to reproduce.

## 5. Build Configuration
### Sanitizers
Always compile with Address Sanitizer (ASan) to catch memory corruption that Swift's type system might miss.
```bash
swiftc -sanitize=fuzzer,address -emit-library harness.swift -o libharness.dylib
```

### Common Pitfalls
- **Module Search Paths**: When fuzzing a Swift Package, ensure the compiler can find the target module via `-I` or by building the package first and linking the resulting `.swiftmodule`.
- **SwiftPM Target Naming**: Ensure your test target is correctly defined in `Package.swift` and that the fuzzer has access to the library's internal symbols if necessary.
- **Darwin vs. Linux**: `Foundation` (especially `Data`, `JSON`, and `URL`) behaves differently on macOS vs. Linux. Ensure your oracles account for platform-specific serialization nuances.
- **Static vs. Dynamic**: If your target depends on dynamic libraries, ensure `DYLD_LIBRARY_PATH` (macOS) or `LD_LIBRARY_PATH` (Linux) is set so the fuzzer can resolve symbols at runtime.
