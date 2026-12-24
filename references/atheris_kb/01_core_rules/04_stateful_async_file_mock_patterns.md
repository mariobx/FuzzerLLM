# Stateful Async File Mock Patterns

## Event Loop Lifecycle

- Create ONE persistent loop per fuzz target: `loop = asyncio.new_event_loop()`.
- Never call `asyncio.run()` inside `TestOneInput` — it raises if a loop is already running and leaks loops across inputs.
- Run coroutines with `loop.run_until_complete(coro)`.
- Create the loop once in `Setup` or lazily; close it in a `atexit` hook or at teardown.

## File and I/O Mocks

- Use `tempfile.TemporaryDirectory()` as a context manager per input so paths are cleaned up even on exceptions.
- Prefer patching the consumer module (`unittest.mock.patch("module.method")`), never the target under test.
- Patch methods on external services (HTTP clients, DB drivers, file objects), not the fuzzed code itself.

## Stateful Class Loops

- Bound `while fdp.remaining_bytes() > 0:` loops with a fixed iteration cap to avoid infinite loops.
- Mutate stateful class fields from `fdp` values each iteration; reset fields to initial values when done.
- Keep a per-input budget: reset all state at the top of `TestOneInput`, never between iterations.
