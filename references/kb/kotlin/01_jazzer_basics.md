# Jazzer Basics (Kotlin)

## Import
`import com.code_intelligence.jazzer.api.FuzzedDataProvider`

## Entrypoint
Inside an `object` or `companion object`:
`@JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider)`

Also supports raw byte overload:
`fun fuzzerTestOneInput(data: ByteArray)`

## Verified FuzzedDataProvider Methods
1. `consumeBoolean()`
2. `consumeByte()`
3. `consumeBytes(n: Int)`
4. `consumeChar()`
5. `consumeCharNoSurrogates()`
6. `consumeDouble()`
7. `consumeFloat()`
8. `consumeInt()`
9. `consumeLong()`
10. `consumeRemainingAsBytes()`
11. `consumeRemainingAsString()`
12. `consumeShort()`
13. `consumeString()`
14. `consumeAsciiString()`
15. `pickValue(values: Array<T>)`
16. `remainingBytes()`

## Exception Handling
- Catch only narrow exceptions: `IllegalArgumentException`, `NumberFormatException`, `IndexOutOfBoundsException`, `NoSuchElementException`.
- Avoid `!!` (not-null assertion).
- NEVER use empty catch blocks like `catch (_: Exception) {}` or `catch (e: Throwable) {}`.
