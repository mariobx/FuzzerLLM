# M20 — Visualizer, CLI Polish, Warnings Cleanup, Docs & PyPI Release

> **Read `milestones/INDEX.md` first.** This milestone brings the entire multi-language `FuzzerLLM v1.0.0` product together cleanly, fixes the minor `v0.3.0` polish items, verifies wheel packaging, and executes the PyPI transition checklist.

## 1. Dependencies & Goal
- **Depends on:** `M15`, `M16`, `M17`, `M18`, `M19`.
- **Goal:**
  1. Polish CLI (`fuzzerllm fuzz`, `rank`, `view`, `doctor`) across all 7 languages (`python`, `c`, `cpp`, `rust`, `go`, `js`, `ts`).
  2. Update & modularize the `aiohttp` + SSE web visualizer (`app.js` split so every JS file is `<400` lines).
  3. Eliminate the `v0.3.0` pytest deprecation warnings (`typer` `is_flag`/`flag_value`, `aiohttp` `web.AppKey`).
  4. Rewrite `README.md` for `FuzzerLLM` (zero-execution workflow, supported languages/engines, quickstart, external `build.sh`/`run.sh` handoff).
  5. Bump `pyproject.toml` to `1.0.0`, hit `>=85%` coverage, verify wheel bundling, and document the final `AtherisLiteLLM` deprecation-redirect release.

## 2. Hard Bans
- **ZERO target execution** anywhere in `src/fuzzer_llm/`.
- **NO `ROI` naming** anywhere in UI, CLI, docs, JSON, or tests.
- **NO secrets / API keys** committed or printed.
- **Do NOT merge `pyproject.toml` `1.0.0` to `main` until user explicitly approves releasing `fuzzerllm`!**

## 3. Exact CLI Flags (`src/fuzzer_llm/cli/fuzz_cmd.py`)
- `--src-dir PATH` (required)
- `--output-dir PATH` (required)
- `--model TEXT` (optional if `FUZZER_LLM_MODEL` set; supports `nyx/`, `ananke/`, `ollama/`, `openai/`, `anthropic/`, `gemini/`, `nous/`)
- `--lang TEXT` (repeatable or comma-separated: `python,c,cpp,rust,go,js,ts`; default = all detected)
- `--engine TEXT` (optional override per language, e.g. `libfuzzer`, `aflpp`, `cargo-fuzz`, `libafl`, `testing-f`, `jazzer-js`, `atheris`)
- `--all-targets` (boolean flag — generate for **ALL** targets surviving hard-rejection + `--min-score`)
- `--limit INT` (mutually exclusive with `--all-targets`; exit `2` if both passed)
- `--min-score FLOAT` (default `0.0`, range `0.0..100.0`)
- `--ranking-weights PATH` (optional YAML/JSON overriding `RankingWeights`)
- `--heuristic-triage` / `--no-heuristic-triage` (default: heuristic 0-token triage ON)
- `--max-repairs INT` (default `2`)
- `--max-tokens INT` (default `6144`)
- `--resume` / `-r` (resume in-place from checkpoints)
- `--no-visualize` (disable background visualizer)

## 4. Exact `doctor` Output (`src/fuzzer_llm/cli/doctor_cmd.py`)
Must exit `0` as long as core Python/DSPy/`tree-sitter`/prompts/KB are healthy, reporting optional host tools cleanly as `[OK]` or `[OPTIONAL MISSING]`:
- Python `>=3.11, <3.14`
- `dspy`, `litellm`, `pydantic`, `tree-sitter` imports
- Bundled `prompts/` (4/4) and `references/kb/<lang>/` (5/5 subdirs: `python`, `c_cpp`, `rust`, `go`, `js_ts`)
- Registered backends (7/7: `python`, `c`, `cpp`, `rust`, `go`, `js`, `ts`)
- Optional host syntax checkers: `ruff`, `mypy`, `clang`, `clang++`, `gofmt`, `node`, `tsc`, plus `atheris` (never fail on missing optional tools!).

## 5. Visualizer Refactor (`src/fuzzer_llm/visualizer/`)
- Switch `app["run_root_dir"]` to `web.AppKey("run_root_dir", Path)` (removes `aiohttp` `NotAppKeyWarning`).
- Add language filter pills (`All`, `Python`, `C`, `C++`, `Rust`, `Go`, `JS`, `TS`).
- Show per-target:
  - Quality tier badge (`GOLD` / `SILVER` / `BRONZE` / `REJECTED`) + `priority_score` + `score_breakdown`.
  - Static check step matrix (`passed` / `failed` / `warning` / `skipped_tool_missing`).
  - CKG caller/test `UsageSnippet` preview pane.
  - Generated harness + `build.sh` + `run.sh` tabbed viewer with copy buttons.
  - `target_ranking.json` table view (sortable by `priority_score`, language, complexity).
- Split `static/app.js` (561 lines in `v0.3.0`) into modular ES files, each `<400` lines:
  - `static/api.js` (fetch + SSE stream)
  - `static/renderers.js` (tab detail, static-check matrix, ranking table)
  - `static/app.js` (state + event wiring)
- Verify every `.js` file with `node --check`.

## 6. Warning Cleanup
- Replace deprecated `typer.Option(..., is_flag=True, flag_value=...)` forms in `cli/` so `pytest` produces `0` Typer deprecation warnings.
- Replace raw `app[...]` string keys in `visualizer/server.py` with `aiohttp.web.AppKey`.

## 7. Release & `AtherisLiteLLM` Deprecation Redirect Checklist
1. Confirm GitHub repo renamed to `mariobx/FuzzerLLM` and local remote updated (`git remote -v`).
2. Confirm PyPI pending Trusted Publisher exists for `fuzzerllm` (`mariobx/FuzzerLLM`, `publish.yml`, environment `pypi`).
3. Confirm GitHub Repo → **Settings** → **Environments** → `pypi` has **Required reviewers** disabled (if Mario wants automatic push-to-`main` publishing without manual clicks).
4. Bump `pyproject.toml` version to `1.0.0`, merge to `main` → `publish.yml` automatically validates, builds, verifies SHA-256, publishes `fuzzerllm==1.0.0` with Sigstore attestations, and tags `v1.0.0`!
5. *(Optional, separate one-off branch/release):* Update PyPI project `AtherisLiteLLM` Trusted Publisher repo name to `FuzzerLLM`, publish a tiny final `AtherisLiteLLM==0.3.1` wheel whose `dependencies = ["fuzzerllm>=1.0.0"]` and CLI stub prints a `DeprecationWarning` directing users to `pip install fuzzerllm`.

## 8. Final Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest --cov=fuzzer_llm --cov-report=term-missing --cov-fail-under=85 -q tests/
for f in src/fuzzer_llm/visualizer/static/*.js; do node --check "$f"; done
.venv/bin/fuzzerllm doctor
! grep -rni "\broi\b" src/fuzzer_llm/ README.md
! grep -rnE "raw\.githubusercontent\.com|RLVR|GRPO|sft_train|dpo_pairs|preflight_gate|fuzz_runner" src/fuzzer_llm/
uv build --wheel --no-build-isolation --out-dir /tmp/fuzzerllm-v1-wheel
python - <<'PY'
import zipfile, pathlib
whl = next(pathlib.Path("/tmp/fuzzerllm-v1-wheel").glob("fuzzerllm-*.whl"))
with zipfile.ZipFile(whl) as zf:
    names = zf.namelist()
for req in ("prompts/", "kb/python/", "kb/c_cpp/", "kb/rust/", "kb/go/", "kb/js_ts/"):
    assert any(f"fuzzer_llm/_bundled_data/{req}" in n for n in names), f"missing {req}"
print("V1_WHEEL_OK", whl.name, len(names))
PY
rm -rf /tmp/fuzzerllm-v1-wheel
```
