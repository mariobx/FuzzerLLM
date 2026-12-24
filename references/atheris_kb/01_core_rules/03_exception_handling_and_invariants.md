# Exception Handling and Invariants

## Expected vs Real Bugs

| Category | Exceptions | Treatment |
| --- | --- | --- |
| Expected (fuzz input invalid) | `ValueError`, `KeyError` | Handle explicitly or let propagate; do not crash the harness |
| Real bug | `AssertionError`, `RuntimeError`, `MemoryError`, `RecursionError`, `ZeroDivisionError` | Treat as crash: log context, re-raise |
| Never | `except Exception: pass` | Swallows bugs and hides crashes from libFuzzer |

## Invariants to Enforce

- Round-trip: every input must round-trip through the transform without data loss.
- Idempotence: applying the transform twice must yield the same result as once.
- Postcondition: every output must satisfy the documented contract (type, range, format).
- State resets: any mutable state mutated per input must be restored before the next input.

## Practice

```python
value = fdp.ConsumeIntInRange(-100, 100)
try:
    # target goes here
    pass
except ValueError:
    return  # input out of contract; skip
assert -100 <= value <= 100
```
