# M12 — Package Rename (`fuzzerllm`), Optional `atheris`, and Static-Only Core

> **Read `milestones/INDEX.md` first.** This milestone makes the repo cleanly named `FuzzerLLM` (`fuzzerllm` / `src/fuzzer_llm/`) and removes **ALL** target/harness execution code from the runtime pipeline.

## 1. Dependencies & Goal
- **Depends on:** Completed `v0.3.0` (`a602de5`).
- **Goal:** Rename `src/atheris_llm/` → `src/fuzzer_llm/`, update `pyproject.toml` so `atheris` is optional and CLI script is `fuzzerllm`, bump default `max_tokens` from `4096` to `6144`, delete live execution modules (`preflight_gate.py`, `fuzz_runner.py`), and keep `pytest` + `ruff` + `uv build --wheel` 100% green.

## 2. Hard Bans
- Do **NOT** delete `LICENSE`, `.claude/`, `.codex/`, `HANDOFF.md`, `.venv/`, or `.archive/`.
- Do **NOT** keep `preflight_gate.py`, `fuzz_runner.py`, or any `subprocess.run` executing generated Python harnesses or target code anywhere in `src/fuzzer_llm/`.
- Do **NOT** add `tree-sitter` yet (that happens in `M13`).
- Do **NOT** push `pyproject.toml` to `main` (triggers PyPI publish).

## 3. Exact Files to Delete
- `src/atheris_llm/verification_engine/preflight_gate.py`
- `src/atheris_llm/verification_engine/fuzz_runner.py`
- Tests strictly testing live execution:
  - `tests/test_fuzz_and_exporter.py` (split: keep trajectory exporter tests, drop live `run_bounded_fuzz` tests)
  - `tests/test_live_atheris_e2e_matrix.py` (delete)
  - Live-only subprocess tests inside `tests/test_preflight_and_guard.py` (keep `harness_regression_guard` tests)

## 4. Exact Files to Rename / Modify
1. `git mv src/atheris_llm src/fuzzer_llm`
2. `git mv references/atheris_kb references/kb/python` (prepare offline multi-lang layout early so wheel bundling only changes once).
3. `pyproject.toml`:
   - `name = "fuzzerllm"`
   - `version = "0.4.0a1"` (alpha pre-release so accidental merges are unmistakably pre-`1.0`)
   - `description = "DSPy-powered, multi-language, static-verified fuzzing harness generator (zero target execution)."`
   - Remove `"atheris>=2.3.0"` from `[project].dependencies`.
   - Add optional extra:
     ```toml
     [project.optional-dependencies]
     atheris = ["atheris>=2.3.0"]
     dev = ["pytest>=8.0.0", "pytest-cov>=6.0.0", "ruff>=0.8.0"]
     ```
   - Update `[project.urls]`:
     `Repository = "https://github.com/mariobx/FuzzerLLM"`
   - Update `[project.scripts]`:
     `fuzzerllm = "fuzzer_llm.cli.app:main"`
   - Update `[tool.hatch.build.targets.wheel]`:
     `packages = ["src/fuzzer_llm"]`
   - Update `[tool.hatch.build.targets.wheel.force-include]`:
     ```toml
     "prompts" = "fuzzer_llm/_bundled_data/prompts"
     "references/kb" = "fuzzer_llm/_bundled_data/kb"
     ```
4. `src/fuzzer_llm/system_config.py`:
   - Add field `fuzzer_llm_model: str | None = None` alongside `atheris_llm_model: str | None = None`.
   - Fallback order in `resolve_stage_llm_config`: `model or global_model or self.fuzzer_llm_model or self.atheris_llm_model`.
   - Change default `max_tokens` in `StageLLMConfig` and `resolve_stage_llm_config` from `4096` to `6144` (fixes `qwen4` truncation discovered in `v0.3.0` live test).
   - Keep `"model_type": "chat"` inside `build_dspy_lm` (required for OpenAI-compatible local servers using `dspy>=3.0.0`).
   - Update `resolve_runtime_paths()` to return `{"prompts_dir": ..., "kb_dir": ...}` pointing at `references/kb` (fallback `src/fuzzer_llm/_bundled_data/kb`).
5. `src/fuzzer_llm/kb/atheris_kb.py`:
   - Update `resolve_default_kb_dir()` to resolve `references/kb/python` (fallback `_bundled_data/kb/python`) until `M14` generalizes it to `kb/kb_loader.py`.
6. `src/fuzzer_llm/verification_engine/repair_loop.py`:
   - Remove all imports/calls to `preflight_gate.py`.
   - Temporarily validate each candidate via `validate_harness_spec(spec)` (pure AST anti-cheat) + `audit_harness_regression(baseline, spec)` (pure static guard).
   - Replace `preflight_classification` field with `static_status: Literal["CLEAN", "HARNESS_DEFECT", "UNVERIFIED"]`.
7. `src/fuzzer_llm/verification_engine/trajectory_exporter.py`:
   - Update `grade_quality_tier(...)` to grade purely on static checks (NO `fuzz_runs`, NO `cov_edges`, NO `has_target_bug`, NO `has_harness_bug`):
     - `GOLD`: valid AST + zero repair issues + all static checks passed + non-empty `seed_inputs` + calls target + has assertions or structured FDP consumption.
     - `SILVER`: valid AST + passed static checks (possibly after repairs), missing assertions or seeds.
     - `BRONZE`: valid syntax + calls target, but one or more optional static warnings remain (or tool skipped and no extra lint).
     - `REJECTED`: invalid syntax, failed anti-cheat AST, or target never called.
8. `src/fuzzer_llm/main_pipeline_orchestrator.py`:
   - Remove `run_bounded_fuzz` call and all execution-only fields (`cov_edges`, `fuzz_runs`, `has_target_bug`, `has_harness_bug`) from `TargetExecutionSummary` and CSV rows.
   - Replace with `static_status: str = ""`, `static_checks_passed: int = 0`, `static_checks_failed: int = 0`, `static_checks_skipped: int = 0`.
9. `src/fuzzer_llm/cli/app.py`, `fuzz_cmd.py`, `doctor_cmd.py`, `view_cmd.py`:
   - Change CLI name from `atherislitellm` to `fuzzerllm`.
   - Remove `--fuzz-seconds` and `--dry-run` flags from `fuzz_cmd.py`.
   - Update `doctor_cmd.py` to stop failing if `atheris` is not installed (report `atheris: optional (not installed)` as `[INFO]` or `[OK]`).
10. Update all imports across `src/fuzzer_llm/` and `tests/` from `atheris_llm` → `fuzzer_llm`.

## 5. Worker Brief Template (1-File Atomic Pattern)
```text
Edit ONLY <EXACT_PATH>.
Replace all imports of `atheris_llm` with `fuzzer_llm`.
Do NOT import `atheris`, `preflight_gate`, or `fuzz_runner`.
Preserve all existing public function names except where listed:
<PASTE EXACT SIGNATURE CHANGES FROM SECTION 4>
Do NOT add subprocess calls, skips, or mock shortcuts.
Stop immediately after editing <EXACT_PATH>.
```

## 6. Verification Gate (Run on Host)
```bash
.venv/bin/pip install -e ".[dev]" --no-build-isolation
.venv/bin/ruff check src tests
.venv/bin/pytest --cov=fuzzer_llm --cov-fail-under=85 -q tests/
.venv/bin/fuzzerllm doctor
uv build --wheel --no-build-isolation --out-dir /tmp/fuzzerllm-m12-wheel
python - <<'PY'
import zipfile, pathlib
whl = next(pathlib.Path("/tmp/fuzzerllm-m12-wheel").glob("fuzzerllm-*.whl"))
with zipfile.ZipFile(whl) as zf:
    names = zf.namelist()
assert any("fuzzer_llm/_bundled_data/prompts/" in n for n in names), "prompts missing"
assert any("fuzzer_llm/_bundled_data/kb/python/" in n for n in names), "kb missing"
assert not any("preflight_gate" in n or "fuzz_runner" in n for n in names), "exec module leaked"
print("WHEEL_OK", whl.name, len(names))
PY
rm -rf /tmp/fuzzerllm-m12-wheel
grep -rnE "preflight_gate|fuzz_runner|import atheris\b" src/fuzzer_llm/ || echo "ZERO_EXEC_IMPORTS_OK"
```
*(Note: string literal `"import atheris"` inside emitted harness source in `harness_emitter.py` is allowed; only actual top-level/runtime `import atheris` statements in `src/fuzzer_llm/` are banned.)*

## 7. Exit Criteria
- `src/atheris_llm/` no longer exists; `src/fuzzer_llm/` contains zero execution modules.
- `fuzzerllm doctor` exits `0` even in a venv without `atheris`.
- `pytest` >=85% coverage, `ruff check` passes, wheel bundles `prompts/` and `kb/python/`.
- Default `max_tokens` is `6144`.
