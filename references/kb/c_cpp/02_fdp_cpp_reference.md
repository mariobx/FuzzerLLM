# LLVM `FuzzedDataProvider` Reference (`<fuzzer/FuzzedDataProvider.h>`)

Header: `#include <fuzzer/FuzzedDataProvider.h>` (shipped with LLVM/Clang compiler-rt).

Construct once per `LLVMFuzzerTestOneInput`:
```cpp
FuzzedDataProvider fdp(data, size);
```

All methods consume bytes safely from the end (and raw data from the start) without ever reading out of bounds.

## Exact 16 Public Methods
1. `bool ConsumeBool()` — consumes 1 byte; returns its least significant bit.
2. `template <typename T> std::vector<T> ConsumeBytes(size_t num_bytes)` — consumes up to `num_bytes` bytes into a `std::vector<T>` (sizeof(T) == 1).
3. `std::string ConsumeBytesAsString(size_t num_bytes)` — consumes up to `num_bytes` bytes into a `std::string`.
4. `template <typename T> std::vector<T> ConsumeBytesWithTerminator(size_t num_bytes, T terminator = 0)` — consumes up to `num_bytes` bytes and appends `terminator`.
5. `size_t ConsumeData(void *destination, size_t num_bytes)` — copies up to `num_bytes` raw bytes into `destination`; returns count written.
6. `template <typename T> T ConsumeEnum()` — consumes an enum value in `[0, T::kMaxValue]`.
7. `template <typename T> T ConsumeFloatingPoint()` — consumes a finite or special floating-point value of type `T`.
8. `template <typename T> T ConsumeFloatingPointInRange(T min, T max)` — consumes a floating-point value in `[min, max]`.
9. `template <typename T> T ConsumeIntegral()` — consumes an integer of type `T` in `[min, max]`.
10. `template <typename T> T ConsumeIntegralInRange(T min, T max)` — consumes an integer of type `T` in `[min, max]`.
11. `template <typename T> T ConsumeProbability()` — consumes a floating-point value in `[0.0, 1.0]`.
12. `std::string ConsumeRandomLengthString(size_t max_length)` — consumes a backslash-escaped variable-length string up to `max_length`.
13. `template <typename T> std::vector<T> ConsumeRemainingBytes()` — consumes all remaining bytes into a `std::vector<T>`.
14. `std::string ConsumeRemainingBytesAsString()` — consumes all remaining bytes into a `std::string`.
15. `template <typename T, size_t size> T PickValueInArray(const T (&array)[size])` (and `std::array` / `std::initializer_list` overloads) — selects one element safely.
16. `size_t remaining_bytes()` — returns bytes not yet consumed.

## Rules
- Never invent non-existent methods (e.g., no `ConsumeVector`, `ConsumeMap`, `PickValueInVector`).
- Guard `ConsumeEnum<T>()` with `T::kMaxValue` defined on the enum.
- Prefer `ConsumeBytesWithTerminator<char>(n)` or `std::string` when passing data to C string APIs.
