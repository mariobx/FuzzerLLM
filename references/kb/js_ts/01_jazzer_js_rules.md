# Jazzer.js Fuzzing Rules (JavaScript & TypeScript)

## Entry Point
```js
module.exports.fuzz = function (data) {
    // data is a Node.js Buffer
};
```
In TypeScript:
```ts
import { FuzzedDataProvider } from "@jazzer.js/core";

export function fuzz(data: Buffer): void {
    const provider = new FuzzedDataProvider(data);
    // ...
}
```
- The exported `fuzz` function receives a raw `Buffer`.
- Use `FuzzedDataProvider` from `@jazzer.js/core` when structured inputs are needed (`consumeBoolean`, `consumeIntegral`, `consumeIntegralInRange`, `consumeNumber`, `consumeNumberInRange`, `consumeString`, `consumeRemainingAsString`, `consumeBytes`, `consumeRemainingAsBytes`, `pickValue`).

## Safety & Anti-Cheat Rules
- Never import or call `child_process`, `eval`, `new Function`, `fs.unlinkSync`, `fs.rmSync`, or `process.exit`.
- Do NOT wrap the entire fuzz target in an empty `try { ... } catch {}` block; only catch expected parser error types/messages.
- Guard input lengths before constructing huge allocations or regex backtracking inputs.
- Never execute `npm install` or `node <harness>` during static generation; verify syntax strictly with `tree-sitter` and optional `node --check` / `tsc --noEmit`.
- Emit `run.sh` (`npx jazzer fuzz_target.js -- -max_total_time=60`) for external sandbox execution.
