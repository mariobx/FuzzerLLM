# Oracles and Security Patterns in JS/TS Fuzzing

Effective fuzzing of JavaScript/TypeScript engines or libraries requires distinguishing between "expected failures" (invalid input) and "true bugs" (engine/logic corruption).

## 1. Security & Integrity Oracles

### Prototype Pollution Detection
When fuzzing parsers or object manipulators, ensure the global `Object.prototype` remains untainted.
```typescript
function checkPrototypePollution(): void {
  const before = Object.prototype.polluted_check;
  // ... target function call ...
  if (Object.prototype.polluted_check !== before) {
    throw new Error("CRITICAL: Prototype Pollution detected");
  }
}
```

### ReDoS (Regular Expression Denial of Service)
Detect catastrophic backtracking by wrapping regex operations in a time-threshold guard.
```typescript
const start = performance.now();
const result = targetRegex.test(fuzzedInput);
if (performance.now() - start > THRESHOLD_MS) {
  throw new Error("ReDoS detected: Execution exceeded time limit");
}
```

## 2. Error Classification

Distinguish between domain-specific errors and engine-level crashes.

| Error Type | Classification | Context |
| :--- | :--- | :--- |
| `SyntaxError` | **Expected** | Invalid grammar/format. |
| `RangeError` | **Expected** | Out of bounds, invalid array length. |
| `TypeError` | **Bug?** | Occurs when calling a valid API with valid types. |
| `ReferenceError` | **Bug** | Accessing undefined variables/globals. |
| `Maximum call stack size exceeded` | **Bug** | Infinite recursion/stack overflow. |
| `__proto__` mutation | **Bug** | Unintended modification of object prototypes. |

## 3. Differential & Round-trip Oracles

### Round-trip (Consistency)
For serializers (JSON, YAML, TOML), ensure `f(inv_f(x)) === x`.
*   **Pattern:** `const output = parse(stringify(input));`
*   **Edge Cases:** Must explicitly handle `NaN`, `-0`, `undefined`, `BigInt`, and `Infinity`.

### Differential (Cross-Implementation)
Compare the target against a "gold standard" (e.g., a native browser API vs. a polyfill).
*   **Pattern:** `assert(target(input) === reference(input));`

## 4. TypeScript & Jazzer.js Pitfalls

### Type Safety vs. Runtime Reality
*   **`tsc --noEmit`**: Use this in CI to ensure fuzzer logic is type-correct without generating artifacts.
*   **`FuzzedDataProvider`**: Data provided is raw. Casting `provider.consumeString()` to a specific type without validation can lead to `TypeError` in the fuzzer itself, masking real bugs.

### Module & Environment Issues
*   **ESM vs. CJS**: `require()` in Node.js may fail on ESM-only packages. Use dynamic `import()` or ensure `package.json` `"type": "module"` is set.
*   **Buffer vs. String**: When fuzzing binary protocols, use `Uint8Array` or `Buffer`. Avoid converting to `string` prematurely, as encoding errors (UTF-8 invalid sequences) may trigger `SyntaxError` before the logic is reached.
*   **Typed Arrays**: When using `provider.consumeBytes()`, wrap in `new Uint8Array(bytes)` to prevent memory alignment issues in the target.
