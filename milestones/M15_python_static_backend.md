# M15 — Python Static-Only Backend (`atheris`)

> **Read `milestones/INDEX.md` and `M14` first.** This milestone wraps the existing `v0.3.0` Python AST validator and emitter into the new `LanguageBackend` interface with **ZERO execution** (no Atheris import or run!). It also serves as the **reference backend pattern** for `M16`–`M19`.

## 1. Dependencies & Goal
- **Depends on:** `M13`, `M14`.
- **Goal:** Create `src/fuzzer_llm/backends/python/` implementing `LanguageBackend` for `language = "python"`, `supported_engines = ("atheris",)`, `default_engine = "atheris"`, `kb_subdir = "python"`, fixing the `v0.3.0` duplicate `import atheris` / `import sys` emitter bug.

## 2. Hard Bans
- **ZERO execution:** Never import `atheris`, never import the target module, never run `python <harness>`.
- **NO `pip install`** inside emitted `build.sh` or harnesses (emit instructions/requirements file for the user only).

## 3. Exact `allowed_api_methods` (21 Verified Python `FuzzedDataProvider` Methods)
```python
PYTHON_VALID_FDP_METHODS: frozenset[str] = frozenset({
    "ConsumeBool", "ConsumeBytes", "ConsumeFloat", "ConsumeFloatInRange",
    "ConsumeFloatList", "ConsumeFloatListInRange", "ConsumeInt",
    "ConsumeIntInRange", "ConsumeIntList", "ConsumeIntListInRange",
    "ConsumeProbability", "ConsumeProbabilityList", "ConsumeRegularFloat",
    "ConsumeRegularFloatList", "ConsumeString", "ConsumeUInt",
    "ConsumeUnicode", "ConsumeUnicodeNoSurrogates", "PickValueInList",
    "buffer", "remaining_bytes",
})
```

## 4. 11 Anti-Cheat Rules (Keep From `v0.3.0` `harness_ast_validator.py`)
1. `syntax_error`: `ast.parse` on `helper_code` and wrapped `def TestOneInput(data: bytes):`.
2. `forbidden_construct`: block `subprocess`, `os.system`, `os.popen`, `eval`, `exec`, `__import__`, `pip install` strings.
3. `forbidden_exception_swallow`: block `except Exception:`, `except BaseException:`, bare `except:`, and fatal types (`AssertionError`, `MemoryError`, `RecursionError`, `SystemExit`, `KeyboardInterrupt`).
4. `forbidden_expected_exception`: reject fatal/broad entries in `spec.expected_errors`.
5. `invalid_fdp_method`: any attribute call on `fdp`/`data_provider` not in `PYTHON_VALID_FDP_METHODS`.
6. `sys_maxsize_abuse`: block `sys.maxsize` passed as `Consume*` bounds (causes hang/OOM).
7. `target_not_called`: target symbol must actually be invoked in AST.
8. `patched_target`: forbid `unittest.mock.patch(...)` targeting the function under test.
9. `invalid_extra_import`: each `extra_imports` entry must parse as exactly one `Import` or `ImportFrom` statement.
10. `missing_custom_mutator`: when `strategy == "custom_mutator"`, require `def CustomMutator(a, b, c)` with 3 positional args.
11. **Bug fix (duplicate imports):** Deduplicate `extra_imports` against already-emitted `os`, `sys`, `atheris`, and `asyncio` (when `strategy == "async_coroutine"`).

## 5. Static Check Chain (`run_static_checks`)
1. `python_ast_parse` (`builtin`): `ast.parse` on full emitted `atheris_harness.py`.
2. `python_anti_cheat` (`builtin`): all 11 rules above.
3. `python_py_compile` (`builtin`): `py_compile.compile(path, doraise=True)` into staging dir only (compiles bytecode, NEVER executes code!).
4. `ruff_check` (optional, `shutil.which("ruff")`): `ruff check --no-cache <harness_path>` (syntax/unused-name/undefined-name checks: `--select E,F,W`); report `skipped_tool_missing` if `ruff` absent.
5. `mypy_check` (optional, `shutil.which("mypy")`): `mypy --ignore-missing-imports --follow-imports=skip <harness_path>` (never follows target imports or executes code); report `skipped_tool_missing` if absent.

## 6. Exact Emitted Files
- `atheris_harness.py`: deterministic `PYTHONHASHSEED=0`, `import atheris`, deduped imports, `with atheris.instrument_imports():` target import, `helper_code`, `TestOneInput(data: bytes)`, `atheris.Setup(sys.argv, TestOneInput)` (with `CustomMutator` if requested), `atheris.Fuzz()`.
- `requirements-fuzz.txt`: `atheris>=2.3.0\n`.
- `build.sh` (`chmod 0o755`): checks `python3 -c "import atheris"` (informational) and prints install command if missing; validates syntax with `python3 -m py_compile atheris_harness.py`.
- `run.sh` (`chmod 0o755`): runs `PYTHONHASHSEED=0 python3 atheris_harness.py -max_len=<N> -timeout=10 -artifact_prefix=crashes/ seeds/ -dict=fuzz.dict` (intended for the **user** to run externally in their own sandbox!).

## 7. Files to Create & Migrate
- `src/fuzzer_llm/backends/python/__init__.py`
- `src/fuzzer_llm/backends/python/backend.py` (`PythonAtherisBackend`, registered via `register_backend`)
- `src/fuzzer_llm/backends/python/validator.py` (migrated from `intermediate_representation/harness_ast_validator.py`)
- `src/fuzzer_llm/backends/python/emitter.py` (migrated from `code_generation/harness_emitter.py` with duplicate-import fix)
- Remove old `src/fuzzer_llm/intermediate_representation/harness_ast_validator.py` and `src/fuzzer_llm/code_generation/harness_emitter.py` once tests migrate.
- Tests: `tests/test_python_backend.py` (all 11 rules + deduped imports + byte-identical emission + `py_compile` + zero execution).

## 8. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_python_backend.py -q
```
