# Atheris FuzzedDataProvider API Reference

## 21 Valid Methods

| Method | Signature |
| --- | --- |
| `ConsumeBool()` | `() -> bool` |
| `ConsumeBytes(count)` | `(int) -> bytes` |
| `ConsumeFloat()` | `() -> float` |
| `ConsumeFloatInRange(low, high)` | `(float, float) -> float` |
| `ConsumeFloatList(count)` | `(int) -> list[float]` |
| `ConsumeFloatListInRange(count, low, high)` | `(int, float, float) -> list[float]` |
| `ConsumeInt(num_bytes)` | `(int) -> int` |
| `ConsumeIntInRange(min, max)` | `(int, int) -> int` |
| `ConsumeIntList(count)` | `(int) -> list[int]` |
| `ConsumeIntListInRange(count, min, max)` | `(int, int, int) -> list[int]` |
| `ConsumeProbability()` | `() -> float` |
| `ConsumeProbabilityList(count)` | `(int) -> list[float]` |
| `ConsumeRegularFloat()` | `() -> float` |
| `ConsumeRegularFloatList(count)` | `(int) -> list[float]` |
| `ConsumeString(max_length)` | `(int) -> str` |
| `ConsumeUInt(num_bytes)` | `(int) -> int` |
| `ConsumeUnicode(max_length)` | `(int) -> str` |
| `ConsumeUnicodeNoSurrogates(max_length)` | `(int) -> str` |
| `PickValueInList(items)` | `(Sequence[T]) -> T` |
| `buffer()` | method -> `bytes` |
| `remaining_bytes()` | method -> `int` |

## Pitfalls

- `ConsumeIntInRange(lo, hi)` requires `lo <= hi`; otherwise it raises `ValueError: empty range`.
- Use `ConsumeUnicodeNoSurrogates(max_length)` when generating UTF-8-safe strings.
- Always bound sizes passed to `ConsumeBytes`, `ConsumeString`, and `*List` methods — unbounded values consume the whole buffer or OOM.
- `buffer()` and `remaining_bytes()` are methods (call them with `()`).
- `ConsumeFloatList(count)` and `ConsumeProbabilityList(count)` consume `count` values from the buffer.
- `ConsumeProbability()` returns a float in `[0, 1]`; `ConsumeProbabilityList` mirrors it.
- `PickValueInList` panics if the list is empty — guard before calling.
