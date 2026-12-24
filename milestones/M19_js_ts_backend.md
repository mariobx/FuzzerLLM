# M19 — JavaScript and TypeScript Backend (`Jazzer.js`)

> **Read `milestones/INDEX.md`, `M14`, and `M15` first.** Remember: `node` is installed on host; `tsc` is **not** installed (verified 2026-12-24). Pure-Python `tree-sitter-javascript`/`tree-sitter-typescript` checks MUST always run; `node --check` and `tsc --noEmit` are strictly optional syntax/type checks (ZERO JS execution, ZERO `npm install`!).

## 1. Dependencies & Goal
- **Depends on:** `M15`.
- **Goal:** Create `src/fuzzer_llm/backends/js_ts/` providing:
  - `JsFuzzBackend` (`language = "js"`, `supported_engines = ("jazzer-js",)`, `default_engine = "jazzer-js"`, `kb_subdir = "js_ts"`)
  - `TsFuzzBackend` (`language = "ts"`, `supported_engines = ("jazzer-js",)`, `default_engine = "jazzer-js"`, `kb_subdir = "js_ts"`)
  - Offline KB under `references/kb/js_ts/`.

## 2. Hard Bans
- **NEVER execute `node <harness.js>`, `npm`, `npx`, `pnpm`, `yarn`, `jest`, or `tsx`** on target repos or generated files.
- **ONLY `node --check <file>`** (syntax-parse only — never runs top-level JS!) and optional **`tsc --noEmit --skipLibCheck <file>`** (if `shutil.which("tsc")` exists).

## 3. API Allowlist Note (Honest Verification Requirement)
Verified directly from `@jazzer.js/core` docs/source during research:
- `FuzzedDataProvider` constructor: `new FuzzedDataProvider(fuzzerInputData)` (wrapping `Buffer` / `Uint8Array`)
- Confirmed JS methods: `consumeIntegral`, `consumeString`
- **Action required during `M19`:** Do NOT blindly guess unverified method names. Keep the default emitted pattern using raw `Buffer` / `data.toString("utf-8")` AND the minimal verified `Jazzer.js` `FuzzedDataProvider` methods (`consumeIntegral`, `consumeString`), OR verify the exact installed `FuzzedDataProvider` method list from `@jazzer.js/core`'s `.d.ts` if the user installs it and add a test asserting every allowlisted name exists in the KB reference doc!

## 4. Exact Anti-Cheat & Safety Rules (`validator.py`)
1. `tree_sitter_parse`: parse `.js` with `tree-sitter-javascript` or `.ts` with `tree-sitter-typescript`; zero `ERROR` / `MISSING` nodes.
2. `entrypoint_present`: CommonJS `module.exports.fuzz = function (data)` (or async equivalent) OR ESM `export function fuzz(data)` / `export async function fuzz(data)`.
3. `forbidden_construct`: block `child_process`, `eval(`, `new Function(`, `process.exit(`, `fs.rmSync(`, `fs.unlinkSync(`, `vm.runInNewContext(`.
4. `swallowed_catch`: block empty `catch {}` / `catch (e) {}` blocks (unless matching an explicitly listed name in `spec.expected_errors` with `if (!(e instanceof ...)) throw e;`).
5. `target_not_called`: `spec.target_callable` must appear in a call expression inside `fuzz`.
6. `input_ignored`: fail if `data` parameter is unused inside `fuzz`.
7. `invalid_fdp_method`: any method call on `fdp`/`provider` (`new FuzzedDataProvider(...)`) must belong to `JS_VALID_FDP_METHODS`.
8. `async_unawaited`: warning if `async function fuzz` calls `target_callable` without `await` or `return`.

## 5. Static Check Chain (`run_static_checks`)
1. `tree_sitter_parse` (`builtin`, always runs).
2. `js_ts_anti_cheat` (`builtin`, always runs).
3. `node_syntax_check` (JS only, optional, `shutil.which("node")`): `node --check <harness_path>` (parse-only, NEVER executes JS!). Report `skipped_tool_missing` if `node` absent.
4. `tsc_no_emit` (TS only, optional, `shutil.which("tsc")`): `tsc --noEmit --strict --skipLibCheck --target ES2022 --module CommonJS <harness_path>`. Report `skipped_tool_missing` if `tsc` absent (missing external module imports reported as `severity="warning"`, not hard defect).

## 6. Exact Emitted Files
- `fuzz_<slug>.js` (JS) or `fuzz_<slug>.ts` (TS).
- `package.fuzz.json`: minimal fragment showing `"@jazzer.js/core"` devDependency and `"fuzz:<slug>"` script (do NOT overwrite user's `package.json`).
- `build.sh` (`chmod 0o755`): prints `npm install --save-dev @jazzer.js/core` (and `typescript ts-node` for TS) reminder and runs `node --check` / `npx tsc --noEmit`.
- `run.sh` (`chmod 0o755`): runs `npx jazzer fuzz_<slug>.js seeds/ -- -max_len=<N> -timeout=10 -dict=fuzz.dict` (or compiled JS for TS).

## 7. Files to Create
- `references/kb/js_ts/01_jazzer_js_rules.md`
- `references/kb/js_ts/02_js_parser_example.js`
- `references/kb/js_ts/03_ts_parser_example.ts`
- `src/fuzzer_llm/backends/js_ts/{__init__,backend,validator,emitter}.py`
- `tests/test_js_ts_backend.py` (JS + TS, all 8 rules, byte-identical output, `node --check` when `node` exists, graceful skip when `tsc` absent).

## 8. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_js_ts_backend.py -q
```
