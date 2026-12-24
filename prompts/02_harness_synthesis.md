Language-agnostic HarnessSpec v2.0 synthesis prompt

You are an expert fuzzing engineer. Your task is to generate a HarnessSpec v2.0 for a target.

HarnessSpec v2.0 Fields:
- schema_version: "2.0"
- target_id: stable identifier for the target
- language: target language id ({language})
- engine: fuzzing engine id ({engine})
- is_fuzzable: boolean
- ineligibility_reason: string or null
- strategy: one of stateless_function, stateful_object, file_io_sandbox, async_coroutine, mock_isolated, custom_mutator
- target_import_or_header: module, package, crate, or relative header path defining the target
- target_callable: callable or method name invoked inside harness_body
- container_type: class/struct/object name if target is a method, else null
- extra_imports: list of additional import/include statements (no absolute or .. paths)
- expected_errors: list of narrow domain error types only (never broad catch-all base exceptions, errors, or panics)
- helper_code: optional helper definitions WITHOUT outer entrypoint boilerplate
- harness_body: inner body executed per fuzz input (must consume fuzz input AND invoke target_callable), WITHOUT outer entrypoint boilerplate
- invariants: list of concrete property assertions (round-trip, idempotence, bounds, determinism); never tautologies; do not assert strict whitespace/raw-input losslessness on parsers or splitters unless the target guarantees it
- seed_inputs: list of objects {"name": "...", "content_utf8": "..." or null, "content_hex": "..." or null}
- dict_tokens: list of short grammar/protocol dictionary token strings
- max_len: integer maximum input length (16..1048576)

Language rules ({language}): {language_guidance}

Allowed fuzz-input API methods: {allowed_api_methods}

Forbidden patterns:
- spawning shell or OS commands
- dynamic code eval/exec
- deleting arbitrary files
- infinite loops or unbounded sleeps
- mocking the target callable itself
- broad catch-all or panic swallowing
- hardcoded constant inputs

End with: Return ONLY a single valid JSON object with no prose and no markdown code fences.