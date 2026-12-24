from __future__ import annotations

def get_file_content() -> str:
    """
    Returns the content for references/kb/js_ts/04_oracles_and_security_patterns.md
    """
    return """# JS/TS Fuzzing: Oracles & Security Patterns

## 1. Prototype Pollution Oracle
Detecting if the fuzzer has mutated `Object.prototype` via `__proto__` or `constructor.prototype`.
```typescript
const before = ({}).polluted;
// ... run target code ...
if (({}).polluted !== before) {
  throw new Error("Prototype Pollution Detected");
}
```

## 2. ReDoS & Resource Exhaustion Guard
Preventing catastrophic backtracking in Regex or infinite loops.
```typescript
const start = performance.now();
const MAX_TIME_MS = 100;
const MAX_INPUT_LEN = 10_000;

if (input.length > MAX_INPUT_LEN) return; // Early exit

// Target execution
target(input);

if (performance.now() - start > MAX_TIME_MS) {
  throw new Error("Potential ReDoS/Timeout");
}
```

## 3. Error Classification (Oracle Logic)
Distinguish between "expected" input-driven errors and "actual" implementation bugs.

| Error Type | Classification | Reason |
| :--- | :--- | :--- |
| `SyntaxError` | **Expected** | Invalid input format. |
| `RangeError` | **Expected** | Out of bounds/invalid numeric range. |
| `TypeError` | **Bug** | Occurs on valid API calls (e.g., `null` passed to non-nullable). |
| `ReferenceError` | **Bug** | Missing global or undefined variable. |
| `__proto__` mutation | **Bug** | Security vulnerability. |
| `Maximum call stack...` | **Bug** | Infinite recursion/Stack overflow. |

## 4. Round-trip & Differential Oracles
Ensuring data integrity through transformations.

### Round-trip (Identity)
`parse(stringify(data)) === data`
*   **Pitfalls:** `NaN !== NaN`, `-0` vs `0`, `undefined` (lost in JSON), `BigInt` (not JSON-serializable).
*   **Fix:** Use custom replacers/revivers or specialized serializers.

### Differential
`Target(input) === ReferenceImplementation(input)`
*   Compare target behavior against a known-good library (e.g., `fast-json-stringify` vs `JSON.parse`).

## 5. TypeScript & Jazzer.js Pitfalls

### Module Systems
*   **ESM vs CJS:** `jazzer.js` often runs in Node.js environments. Ensure `package.json` `"type": "module"` is set if using `import`.
*   **Dynamic Imports:** Use `await import()` if the target is an ESM module being called from a CJS fuzzer.

### FuzzedDataProvider Usage
*   **Buffer vs String:** Use `provider.consumeBytes(n)` for raw binary and `provider.consumeString(n)` for UTF-8.
*   **Typed Arrays:** Use `provider.consumeBytes(n)` then wrap in `new Uint8Array(buffer)` to avoid memory fragmentation.
*   **Type Safety:** Always validate `provider.consumeInt32()` results if they are used as array indices to prevent `RangeError` before the target is even reached.

### Static Analysis
*   Run `tsc --noEmit` as a pre-fuzzing step to ensure the fuzzer harness itself is type-sound.
"""

if __name__ == "__main__":
    print(get_file_content())
