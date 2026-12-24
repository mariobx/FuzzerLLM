# Common Atheris / libFuzzer / Python Error Catalog

| Error | Cause | Fix |
| --- | --- | --- |
| `AttributeError: 'FuzzedDataProvider'` | Misspelled or missing `Consume*` method / wrong import | Call valid CamelCase methods on the fdp instance (e.g. fdp.ConsumeBytes(n), fdp.ConsumeUnicodeNoSurrogates(n)); verify against the 21 valid methods. |
| `TypeError: missing required positional argument` | `ConsumeString()` / `ConsumeBytes()` called without required arg | Pass `max_length` / `count` explicitly |
| `ModuleNotFoundError` | Target module not on `sys.path` or not installed | Set PYTHONPATH to the target's source_root (never run pip install inside a harness). |
| `ValueError: empty range` | `ConsumeIntInRange(lo, hi)` with `lo > hi` | Enforce `lo <= hi`; clamp fuzz values |
| `custom_mutator` signature | Must be `def custom_mutator(data: bytes, max_size: int, seed: int) -> bytes` | Match exact signature; return modified bytes |
| libFuzzer `-timeout=` | Input exceeds timeout; slow target or huge input | Raise `-timeout=` or shrink input via `-max_len=` |
| `-max_len=` | Deep branches never reached; inputs truncated | Raise `-max_len=` or bound `ConsumeBytes` sizes |
| OOM | Unbounded `ConsumeBytes`/`*List` or leaked state per input | Bound sizes; reset mutable state every input |
