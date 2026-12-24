from __future__ import annotations

import os

def write_milestone() -> None:
    """
    Writes the milestone file for Kotlin/JVM Oracles and Pitfalls.
    """
    content = """# Kotlin/JVM Oracles and Jazzer Pitfalls

## 1. Exception Classification (Oracles)
To avoid "noise" in fuzzing, distinguish between expected domain errors and genuine bugs.

### Expected Exceptions (Handle/Catch)
These represent invalid input and should not crash the fuzzer:
- `IllegalArgumentException`, `NumberFormatException`
- Domain-specific parsing exceptions (e.g., `InvalidFormatException`)
- `IOException` (if simulating external input)

### Genuine Bugs (Fail the Fuzzer)
These indicate logic errors or resource exhaustion:
- `NullPointerException` (NPE)
- `IndexOutOfBoundsException` / `ArrayIndexOutOfBoundsException`
- `ClassCastException`
- `AssertionError`
- `StackOverflowError` / `OutOfMemoryError` (Resource exhaustion)

## 2. Jazzer Entry Points (Kotlin/JVM)
Jazzer requires a static entry point. In Kotlin, use `@JvmStatic`.

### Pattern A: Companion Object (Recommended)
```kotlin
class MyFuzzer {
    companion object {
        @JvmStatic
        @JvmName("fuzzerTestOneInput")
        fun fuzzerTestOneInput(data: FuzzedDataProvider) {
            val input = data.consumeString(100)
            // Test logic
        }
    }
}
```

### Pattern B: Top-level Function
Requires `@file:JvmName("FuzzerEntry")` at the top of the file to ensure the class name is predictable for the Jazzer CLI.

## 3. Testing Oracles & Invariants
### Round-trip Invariant
For parsers/serializers: `parse(toString(obj)) == obj`.
### Algebraic Invariants
- `equals`/`hashCode`: If `a == b`, then `a.hashCode() == b.hashCode()`.
- `compareTo`: Transitivity (`a < b && b < c => a < c`) and antisymmetry.
- `Set`/`Map`: Adding an element and removing it should return the collection to its original state.

## 4. Kotlin-Specific Pitfalls
- **The `!!` Operator**: Using `!!` in a harness converts a potential logic error into a `NullPointerException`. While technically a bug, it often masks the *root cause* of why the data was null.
- **`lateinit` Uninitialized**: Accessing an uninitialized `lateinit var` throws `UninitializedPropertyAccessException`. This is a harness bug, not a target bug.
- **Regex Backtracking**: `kotlin.text.Regex` is susceptible to catastrophic backtracking. Use `data.consumeString()` with length limits to prevent ReDoS.
- **Unbounded Allocation**: Avoid `data.consumeInt()` to size collections or `StringBuilder` without a maximum bound. This triggers `OutOfMemoryError` easily.

## 5. JVM & OSS-Fuzz Packaging
- **Instrumentation**: Use `--instrumentation_includes` to limit coverage to your target package, preventing the fuzzer from wasting time in standard libraries.
- **Classpath**: Ensure the target JAR and its dependencies are on the classpath. Avoid conflicts between `kotlin-stdlib` versions.
- **Autofuzz**: When using OSS-Fuzz, ensure your harness is optimized for the specific target architecture and doesn't include heavy framework initialization (e.g., Spring/Ktor) inside the loop.
"""

    file_path = "references/kb/kotlin/04_oracles_and_jvm_pitfalls.md"
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(content.strip())

if __name__ == "__main__":
    write_milestone()
