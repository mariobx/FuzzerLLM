# Common Pitfalls (Kotlin/Jazzer)

## Forbidden Operations
- `Runtime.getRuntime().exec`
- `ProcessBuilder`
- `File.delete`
- `System.exit`
- `Thread.sleep`
- Unbounded allocations from `consumeInt()`

## Best Practices
- Always bound list/string sizes using:
  - `consumeInt(min, max)`
  - `consumeString(maxLen)`
