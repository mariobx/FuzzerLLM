Inspect the target function/method/class and classify it for Atheris fuzzability. Emit exactly one JSON object with these fields:

- is_fuzzable: boolean
- ineligibility_reason: string or null
- recommended_strategy: exactly one of stateless_function, stateful_class, file_io_sandbox, async_coroutine, mock_isolated, custom_mutator
- risk_score: integer 1 to 10
- needs_mocking: boolean
- needs_temp_files: boolean
- is_async: boolean
- rationale: string

Strategy guidance:
- stateless_function: pure function with no observable side effects; test directly with generated inputs.
- stateful_class: class that maintains meaningful state across inputs; harness must instantiate and persist it, using a fresh instance per run.
- file_io_sandbox: target performs file or filesystem I/O; sandbox filesystem paths and restrict writes.
- async_coroutine: target is an async function/coroutine; harnesses use a persistent asyncio.new_event_loop() and drain it between inputs, never asyncio.run() per input.
- mock_isolated: target depends on external services, network, or heavy state; mock those dependencies rather than the target callable itself.
- custom_mutator: target has a bespoke input encoding or needs a structure-aware mutator beyond FDP.

For each pick, give a one-sentence rationale explaining the choice. Never emit multiple strategies or non-JSON prose.
