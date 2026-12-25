# Kotlin/JVM Oracles and Jazzer Pitfalls

## 1. Exception Classification (Oracles)
To minimize noise and maximize signal, distinguish between expected domain errors and genuine software defects.

### Expected Exceptions (Catch/Ignore)
These represent validly handled "bad input" and should not trigger a fuzzer failure:
- `IllegalArgumentException`, `NumberFormatException`
- Domain-specific parsing exceptions (e.g., `JsonParseException`, `InvalidFormat`)
- `IOException` (when simulating external I/O boundaries)

### Genuine Bugs (Fail the Fuzzer)
These indicate logic errors, contract violations, or resource exhaustion:
- `NullPointerException` (NPE)
- `IndexOutOfBoundsException` / `ArrayIndexOutOfBoundsException`
- `ClassCastException`
- `AssertionError`
- `StackOverflowError` (Recursion depth issues)
- `OutOfMemoryError` (Unbounded allocation)

## 2. Jazzer Entry Points (Kotlin/JVM)
Jazzer requires a static entry point. Because Kotlin functions are not natively static, use `@JvmStatic`.

### Pattern A: Companion Object (Standard)
```kotlin
class MyFuzzer {
    companion object {
        @JvmStatic
        fun fuzzerTestOneInput(data: FuzzedDataProvider) {
            val input = data.consumeString(1024)
            // Target logic
        }
    }
}
```

### Pattern B: Top-level Function
If using top-level functions, use `@file:JvmName("FuzzerEntry")` at the top of the file to provide a predictable class name for the Jazzer CLI.

## 3. Testing Oracles & Invariants
### Round-trip Invariants
For serializers/parsers: `parse(obj.toString()) == obj`.

### Algebraic Invariants
- **Equality**: If `a == b`, then `a.hashCode() == b.hashCode()`.
- **Comparison**: `compareTo` must satisfy transitivity (`a < b && b < c => a < c`) and antisymmetry.
- **Set/Map**: Adding and then removing an element must return the collection to its original state.

## 4. Kotlin-Specific Pitfalls
- **The `!!` Operator**: Using `!!` in a harness often converts a logic error into a `NullPointerException`. While technically a bug, it can mask the actual state of the system that led to the nullity.
- **`lateinit` Access**: Accessing an uninitialized `lateinit var` throws `UninitializedPropertyAccessException`. This is typically a harness setup error, not a target bug.
- **Regex Backtracking**: `kotlin.text.Regex` is vulnerable to catastrophic backtracking (ReDoS). Always bound input lengths when fuzzing regex-heavy code.
- **Unbounded Allocation**: Never use `data.consumeInt()` directly to size a `StringBuilder`, `ArrayList`, or `ByteArray`. This leads to trivial `OutOfMemoryError` crashes. Always use `min(data.consumeInt(), MAX_SAFE_SIZE)`.

## 5. JVM & OSS-Fuzz Packaging
- **Instrumentation**: Use `--instrumentation_includes` to restrict coverage to your target package. This prevents the fuzzer from wasting cycles instrumenting the entire `kotlin-stdlib` or `java.*` packages.
- **Classpath Conflicts**: Ensure the `kotlin-stdlib` version in your harness matches the target library to avoid `NoSuchMethodError` or `ClassCastException` during fuzzing.
- **Autofuzz Caveats**: When using OSS-Fuzz, avoid heavy framework initialization (e.g., Spring, Ktor) inside the `fuzzerTestOneInput` loop. Move setup to a static block or constructor.
