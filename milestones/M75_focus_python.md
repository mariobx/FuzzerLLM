# M75 — Language Focus: Python (Atheris) Deep Hardening

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/backends/python/validator.py`

## Concrete Checks to Add
1. `async_run_in_harness` (`severity="error"`): when `spec.strategy == "async_coroutine"` and `asyncio.run(` is called inside `TestOneInput`, flag it (persistent loop required between fuzz iterations).
2. `file_io_unsandboxed` (`severity="warning"`): when `spec.strategy == "file_io_sandbox"` and `open(` appears without `TemporaryDirectory` / `NamedTemporaryFile` / `mkdtemp`, warn.
3. `fdp_invalid_width` (`severity="error"`): when `fdp.ConsumeInt(n)` or `fdp.ConsumeUInt(n)` passes a constant integer `<= 0` or `> 64`, flag it.
4. `silent_narrow_except_pass` (`severity="warning"`): when an `ast.ExceptHandler` catches a narrow exception with body consisting only of `ast.Pass` and no comment/counter/return, emit a warning (note: AST has no comments, check `len(node.body) == 1 and isinstance(node.body[0], ast.Pass)`).

## Verification
- `ruff check src/fuzzer_llm/backends/python/validator.py`
- `pytest tests/test_backends.py -q`
