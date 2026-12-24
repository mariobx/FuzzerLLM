# FuzzerLLM Local-LLM Benchmark Scoreboard

Live tracking of static-only harness generation across real OSS parser repos (`/tmp/fuzzerllm-eval-corpus/`, never committed) and multi-language fixtures. Zero target execution inside `src/fuzzer_llm/`.

## Hard Quality Rubric
- **GOLD**: `error_count == 0`, `warning_count == 0`, `calls_target == True`, `len(invariants) >= 1`, `len(seed_inputs) >= 1`
- **SILVER**: `error_count == 0`, `calls_target == True` (e.g., `WARNING_ONLY` like external header missing in isolated staging dir, or missing seed/invariant)
- **BRONZE**: `error_count == 0`, exported cleanly but missing `calls_target`
- **REJECTED**: synthesis failed or `error_count > 0` after `max_repairs`

## Round History

| Round | Commit | Model | Targets | GOLD | SILVER | BRONZE | REJECTED | First-Pass Clean | Repaired | Avg Time/Target | Key Finding / Fix |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 0 | `9dd459c` | — | — | — | — | — | — | — | — | — | Wired `multilang_pipeline.py`, fixed public-API ranking (`cJSON`/`jsmn`/`python-semver`), removed personal hardcoding (`M23`) |
| 1 | `9dd459c` | `unsloth/ornith` (thinking ON) | 2 | 0 | 0 | 0 | 2 | 0 | 0 | >180s | Truncated at `max_tokens=8192` inside `<think>`; proved need for `M24` `--disable-thinking` |
| 2 | `c0b678a` | `unsloth/ornith` (`--disable-thinking`) | 12 | 2 | 0 | 0 | 10 | 1 | 1 | 25.8s | **2/2 GOLD on Python (`tomli`: `9.1s`/`22.8s`)!** 10/10 non-Python failures were bare `extra_imports` in emitters (`M25`) — harness bodies themselves had real round-trip oracles! |
| 3 | `b0e79f7` | `unsloth/ornith` (`--disable-thinking`) | 14 | 12 | 0 | 0 | 2 | 5 | 7 | 18.7s | **`M25` jump: 16.7% -> 85.7% GOLD!** `cjson`/`jsmn`/`tomli`/`rust-semver`/`godotenv`/`json5` all `2/2 GOLD`. Critical code audit caught 4 semantic bugs (`inih` C++ ctor, Rust `crate::`/missing fmt arg, Go `package target_test`, JS `consumeIntegral(0,2)`) -> opened `M26` |
| 4 | `ae0dd7f` | `unsloth/ornith` (`--disable-thinking`) | 14 | 11 | 0 | 0 | 3 | 7 | 4 | 18.6s | **`M26` quality jump: first-pass 0-repair GOLD jumped `5 -> 7` (`json5` 2/2 0-rep, `rust-semver` 2/2 0-rep, `godotenv.Unmarshal` `package godotenv_test` 0-rep, `cjson` & `jsmn` & `tomli` 2/2 GOLD!).** Audit caught Go `seed_arity_match` comma-in-`{}` bug + Rust missing `Unstructured::new` check -> opened `M27` |
| 5 | `dde4ce2` | `unsloth/ornith` (`--disable-thinking`) | 14 | 11 | 0 | 0 | 3 | 8 | 3 | 17.5s | **`godotenv` 2/2 0-rep GOLD, `rust-semver` 2/2 0-rep GOLD, `json5` 2/2 0-rep GOLD, `cjson` 2/2 GOLD, `jsmn` 2/2 GOLD!** |
| 5 | `dde4ce2` | **`unsloth/qwen4` (`--disable-thinking`)** | **7** | **7** | **0** | **0** | **0** | **5** | **2** | **14.9s** | **100% GOLD (`7/7`) across ALL 7 OSS repos in `1m44s`!** Audit confirmed OSS-Fuzz-grade harnesses (`cJSON` `parse_end` bounds check, `jsmn` 2-pass token count, `inih` `INIReader.h` passed `clang++ -fsyntax-only` 0-rep, `rust-semver` `#[derive(Arbitrary)]` structured generator, `godotenv` `t.TempDir()`, `json5` reviver fuzzing) |
| 3–5 | `b0e79f7` | `nyx/MiMo-V2.6-Distill-Qwen-9B` (9B laptop) | 3 | 1 | 1 | 0 | 1 | 1 | 1 | ~377s | Proved small 9B laptop model achieves **`tomli` GOLD**, **`rust-semver` SILVER (0-rep)**; `jsmn` hit pre-`M26` wrapper brace bug; NYX `godotenv` truncated at slow `13 tok/s` |
| 6 | `dde4ce2` | `unsloth/cascade` (`--disable-thinking`) | 7 | 5 | 1 | 0 | 1 | 3 | 3 | 48.1s | **`6/7` (`85.7%`) GOLD+SILVER across ALL 7 OSS repos!** `cjson`/`inih`/`tomli`/`rust-semver`/`godotenv` **GOLD**, `jsmn` **SILVER** (`null_termination_warning`); only `json5` failed on duplicate `import { parse }` -> opened `M28` |
| 6 | `dde4ce2` | `unsloth/flint` (`--disable-thinking`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 158s | Ignored `chat_template_kwargs.enable_thinking=false` and truncated at `max_tokens=4096` (stopped early to avoid wasting GPU time) |
| **7 (Final)** | `M28` | **`unsloth/qwen4`** | **8** | **8** | **0** | **0** | **0** | **7** | **1** | **12.5s** | **100% GOLD (`8/8`) across ALL 7 languages (`cjson`, `jsmn`, `inih`, `tomli`, `rust-semver`, `godotenv`, `json5`, `uri_parser.ts`)** |
| **7 (Final)** | `M28` | **`unsloth/muse`** | **8** | **8** | **0** | **0** | **0** | **6** | **2** | **67.7s** | **100% GOLD (`8/8`) across ALL 7 languages** (incl. `inih` C++ `INIReader.GetBoolean`!) |
| **7 (Final)** | `M28` | **`unsloth/cascade`** | **8** | **7** | **1** | **0** | **0** | **5** | **3** | **39.7s** | **100% CLEAN (`7 GOLD + 1 SILVER`, `0` errors) across ALL 7 languages!** |
| **7 (Final)** | `M28` | **`unsloth/ornith`** | **8** | **7** | **0** | **0** | **1** | **6** | **1** | **16.0s** | **`7/8` GOLD (`6/8` 0-rep)** — `cjson`/`jsmn`/`tomli`/`rust-semver`/`godotenv`/`json5`/`fixtures-ts` all GOLD; `inih` C++ 1 err |

## Final R7 Aggregate (4 Distinct Local Model Families × All 7 Languages)
- **Total targets**: `32` (`cjson`, `jsmn`, `inih`, `tomli`, `rust-semver`, `godotenv`, `json5`, `fixtures-ts`)
- **Static CLEAN (`0` errors, `0` warnings)**: **`31 / 32` (`96.9%`)**
- **GOLD**: **`30 / 32` (`93.8%`)**
- **First-Pass (`0` repairs)**: **`24 / 32` (`75.0%`)**
- **Progression**: R2 `2/12` (`16.7%` GOLD) → R3 `M25` `12/14` (`85.7%`) → R4–R5 `M26`–`M27` (`qwen4` `7/7`, `cascade` `6/7`) → **R7 `M28` `30/32` (`93.8%` GOLD, `96.9%` CLEAN across 4 distinct model families!)**

## Round 8 (`M32`) — Hard 10-OSS-Repo + TS Stress Test (Ananke + NYX, `--oracle-mode auto`)

Added 3 untouched harder repos (`simpleini` C++ header-only, `python-semver`, `gjson`) plus `M29`–`M31` (`constraints.py`, `dict_miner.py`, QuartetFuzz `quality_scorer.py` P1–P4, OSS-Fuzz `project.yaml`, `seeds_manifest.json`, `go_skip_in_fuzz`).

| Model | Host | Targets | GOLD | SILVER | CLEAN | REJECTED | Avg Q (P1–P4) | Key Result |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **`unsloth/qwen4`** | Ananke | 11 | **9** | 1 | **10** | 1 | **87.3** | `cjson` round-trip `cJSON_PrintUnformatted` + `cJSON_Delete` (`q=90.0`), `fixture-ts` `q=100.0`, `10/11` in `2m36s` (`12.9s` avg); only `simpleini` `SI_UTF8` macro scope failed |
| **`nyx/gemma-4-26B-A4B-it`** | NYX | 11 | **9** | 1 | **10** | 1 | **88.2** | `tomli`/`python-semver`/`fixture-ts` **`q=100.0`**, `godotenv` `q=95.0`, **`simpleini` GOLD `q=90.0`**, `gjson` `q=85.0`! Post-fix `json5` re-run: **GOLD `q=90.0` (0-rep)** → **`11/11` CLEAN (`10 GOLD + 1 SILVER`)**! |
| **`unsloth/ornith`** | Ananke | 11 | **9** | 0 | **9** | 2 | **87.3** | `8/11` 0-rep (`18.3s` avg): **`simpleini` GOLD `q=90.0` (0-rep)**, `python-semver` `q=100.0` (verified live post-fix `fdp` + `from semver.version import Version`), `gjson` `q=85.0` (verified live `package gjson`) |
| **`unsloth/cascade`** | Ananke | 11 | **7** | 1 | **8** | 3 | **75.9** | `inih` `q=100.0`, **`simpleini` GOLD (0-rep)**, `gjson` GOLD (0-rep), `godotenv` GOLD (0-rep), `cjson` GOLD (0-rep); `python-semver` truncated at `4096` tokens |

- **R8 Baseline Aggregate (44 targets):** **`34/44` GOLD (`77.3%`), `37/44` CLEAN (`84.1%`)**
- **Untouched hard repos:** `gjson` **`4/4` GOLD (`100%`, 0-rep)** · `simpleini` **`3/4` GOLD** · `python-semver` **`3/4` GOLD**
- **Bugs caught & fixed live in `M32`:**
  1. `backends/python/emitter.py`: auto-emit `fdp = atheris.FuzzedDataProvider(data)` when `fdp.` is used + `from <mod> import <Class>` for bare `Class.method` calls.
  2. `backends/go/emitter.py`: emit in-package `package <pkg>` (not `package <pkg>_test`) when target is called bare locally.
  3. `backends/js_ts/emitter.py`: regex-strip single- and double-quoted duplicate `@jazzer.js/core` `FuzzedDataProvider` imports from both `helper_code` and `harness_body`.
  4. Verified post-fix live: `ornith/python-semver` (`q=100.0`), `ornith/gjson` (`q=85.0`), and `nyx/gemma-4-26B-A4B-it` `json5` (`GOLD q=90.0`, 0-rep).

## Round 9 (`M36`) — Unseen HTTP Parsers, Round-Trip Mode & Multi-Target `SUMMARY.md`

Added 2 brand-new unseen real-world HTTP parser repos (`picohttpparser` C, `httparse` Rust), `--oracle-mode roundtrip` on `cjson`, and `--limit 2` multi-target `python-semver-x2` (7 targets/model × 3 models = `21` targets).

| Model | Host | Targets | GOLD | SILVER | CLEAN | REJECTED | First-Pass | Key Result |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **`unsloth/qwen4`** | Ananke | 7 | **5** | 1 | **6** | 1 | **4** | `picohttpparser` GOLD `q=90.0`, `httparse` GOLD `q=95.0` (0-rep), `cjson-rt` GOLD `q=95.0` (0-rep), `python-semver-x2` `2/2` GOLD `q=100.0` |
| **`unsloth/ornith`** | Ananke | 7 | **6** | 0 | **6** | 1 | **6** | `6/6` GOLD **all 0-rep** in `1m55s`: `picohttpparser` `q=90.0`, `httparse` `q=90.0`, `cjson-rt` `q=85.0`, `gjson` `q=85.0`, **`simpleini` `q=90.0` (0-rep)**, `Version.parse` `q=100.0` |
| **`nyx/gemma-4-26B-A4B-it`** | NYX | 7 | **5** | 1 | **6** | 1 | **4** | `picohttpparser` GOLD `q=90.0`, `httparse` GOLD `q=90.0` (0-rep), `gjson` GOLD `q=85.0` (0-rep), `python-semver-x2` `2/2` GOLD `q=100.0` |

- **R9 Aggregate (21 targets):** **`16/21` GOLD (`76.2%`), `18/21` CLEAN (`85.7%`), `14/21` first-pass (`66.7%`)**
- **Unseen HTTP parsers:** `picohttpparser` **`3/3` GOLD** · `httparse` **`3/3` GOLD (`0-rep` × 3)**
- **Local-model-authored `M37`–`M40`:** `unsloth/ornith` authored and self-fixed `seed_generator.py` (`96%` cov), `oracle_auditor.py` (`98%` cov), `cpp_context.py` (`87%` cov), `tests/test_m37_m39.py`, and applied 11 JSON patches to wire `multilang_pipeline.py` (verified live on `picohttpparser`: `GOLD q=90.0`, 0-rep, `13.5s`, 12 merged HTTP seeds + `oracle_audit`).

## Round 10 (`M59`–`M60`) — Full 60-Milestone Capstone (Ananke + NYX, OSS-Fuzz Compliant)

All `M41`–`M58` modules, tests, and wiring patches were authored and self-fixed by local models (`unsloth/ornith` on Ananke + `nyx/gemma-4-26B-A4B-it` on NYX) with `0` direct host code edits.

- **Live R10 `unsloth/ornith` results:**
  - `cjson` (`--oracle-mode roundtrip --html-report`): **GOLD `q=85.0` (0-rep, `10.5s`)**
  - `gjson` (`--html-report`): **GOLD `q=85.0` (0-rep, `10.4s`)**
  - `httparse` (Rust): **GOLD `q=100.0` (`rep=1`, `73.2s`)**
  - `picohttpparser` (`--html-report --ci-pack --export-sarif`): `oss_fuzz_compliance.json` **`{"compliant": true, "issues": []}`**, plus `checksums.json`, `reproduce.md`, `.github/workflows/clusterfuzzlite.yml`, `report.html`, `pico.sarif`
- **Live CLI verification:** `fuzzerllm audit` (`audit_pico.sarif`) and `fuzzerllm diff` (Markdown table comparing `pico` vs `cjson`) both verified live.
- **M60 Final Gate:** `ruff check src tests` clean · **`337 passed in 9.50s`, `86.27%` coverage** · `node --check` clean (4 JS modules) · `fuzzerllm doctor` `8/8 [OK]` · wheel `133` files (`25` KB) · all grep audits `CLEAN`.

## Round 11–12 (`M116`–`M120`) — Full 9-Language × 2-Machine Live Sweep (Incl. Kotlin & Swift)

Added pure-Kotlin (`kotlin-semver`) and pure-Swift (`tinycsv`) OSS parser repos alongside all 7 core languages (36 targets total, `--disable-thinking --heuristic-triage --limit 2`). Live Kotlin testing surfaced and fixed `corpus_deduper.py` handling `content_utf8=None`.

| Model | Targets | GOLD | SILVER | BRONZE | REJECTED | Zero-Error | Avg Q (P1–P4) | Key Highlights |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **`ornith` (35B MoE A3B)** | 18 | **12** | 1 | 2 | 3 | **15/18 (83.3%)** | **86.1** | `kotlin-semver` **2/2 GOLD (92.5, 0-rep)**, `godotenv` 2/2 GOLD (90.0), `json5` 2/2 GOLD (90.0), `ts` 2/2 GOLD (95.0), `rust-semver` 2/2 GOLD (85.0), `tomli` 1G+1S (92.5), `tinycsv` 2/2 BRONZE (77.5) |
| **`gemma-4-26B-A4B-it` (26B MoE A4B)** | 18 | **12** | 3 | 2 | 1 | **17/18 (94.4%)** | **88.3** | `ts` **2/2 GOLD (100.0, 0-rep)**, `kotlin-semver` **2/2 GOLD (92.5)**, `godotenv` 2/2 GOLD (90.0), `json5` 2/2 GOLD (90.0), `rust-semver` 2/2 GOLD (75.0), `tomli` 2/2 SILVER (95.0), `jsmn` 1G+1S (85.0), `simpleini` 1G (100.0)+1R, `tinycsv` 2/2 BRONZE (80.0) |

- **Aggregate (36 targets, 9 languages × 2 local model endpoints):** **`24/36` GOLD (`66.7%`) · `28/36` GOLD+SILVER (`77.8%`) · `32/36` zero-error (`88.9%`) · Avg Q `87.2/100`**
- **Perfect `4/4` GOLD languages across both endpoints:** Kotlin (`92.5`), Go (`90.0`), JS (`90.0`), TS (`97.5`), Rust (`80.0`).
- **`M120a` & `M120` Gate:** PEP 561 `py.typed`, `__version__ = "0.4.0a1"`, strict Ruff (`E,F,I,UP,B,SIM`) clean, `ARCHITECTURE.md`, `pipeline_reporting.py` + `pipeline_helpers.py` extracted (`multilang_pipeline.py` `993 -> 765` LOC), `384 passed`, `87%` coverage.

## Post-M120 Deep Audit, Hardening & Test Expansion

Four parallel audit subagents inspected the full codebase (architecture, all 9 backends & OSS-Fuzz, CLI/pipeline/visualizer, and Wave 4–7 modules/tests), followed by four parallel fix subagents and a dedicated regression-test hardening pass:

- **Security & CLI:** `--api-key` redaction in `.last_run`, strict `project_name`/`target_name` validation in `oss-fuzz-export` & `oss_fuzz_pack`, git URL scheme/params/traversal guards in `target_discovery`, `prompt_loader` traversal guard & single-pass `render_prompt`, `doctor` scheme check & `/v1` stripping, `audit_cmd` `risk.message` crash fix + 9-language support + `run_dir/metadata_index.json`, `diff_cmd` equal-score tier changes & pipe escaping, `triage` recursive scan + `clusterfuzz_issues.md`, `cost_tracker` local `api_base` detection, `logging_config` 8 missing CSV columns, `.env`/`.env.*` added to `.gitignore`.
- **Backends & OSS-Fuzz (9/9 languages):** `static_engine` now merges `backend.validate_spec(spec)` steps; Kotlin emits FDP/alloc/unwrap/`target_not_called` steps, fixes double `import`, adds `run.sh` shebang, isolates `kotlinc -d <tmp>`; Swift strips comments/strings (incl. `"""` and nested `/* */`), validates `helper_code`, populates `api_calls`/`calls_target`/`has_assertions`, ignores argument labels in `swift_input_ignored`; Go fixes backslash `IndexError`, balanced `f.Add`, `\r`/`\t` escaping, `content_hex` seeds; C/C++ guards `-I` traversal, fixes trailing `return 0;`, `std::remove`, destructors, and `ConsumeIntegralInRange` message; TS compiles to `.fuzz_out`; Python catches `unittest.mock.patch` and scopes `calls_target` to `TestOneInput`; Rust fixes format-arg macro parsing & turbofish; `oss_fuzz_pack`/`oss_fuzz_compliance`/`build_sh_linter` aligned across all 9 languages.
- **Visualizer (verified live on 9-language Round 11 runs):** Fixed all 9 API-to-UI mismatches (`run_summary` chips, `cost_summary`, `tier_reasons`, `repair_history`, `usage_snippets.snippet`, `complexity_proxy`, stage strip classes, SSE refresh, `.panel-body` preserving `<h2>` headings), added Kotlin & Swift pills, capped SSE retries, returned 403 on `%00`, raised bind errors, zero unsafe DOM APIs.
- **Core, KB & Wave 4–7:** Shared BM25 (`kb/_bm25.py`) + honored `kb_subdir`; `ingestion/ckg_models.py` broke 3-way lazy cycle; `stack_parser`/`crash_deduper` fixed for UBSan/ASan/Rust/Go/Swift/demangled C++; `ci_templates` valid matrix YAML (no zeroed digest); `custom_mutator` safe AFL++ C signature & bounds; `libafl_scaffold` `${TARGET_NAME}_cmplog`; `html_report`/`sarif_exporter`/`sarif_loader` schema fixes; `kotlin_ckg`/`swift_ckg` `type_annotation`/scope/visibility/callee fixes; `quality_scorer` tautology filtering before oracle credit.
- **Final Gate:** Strict Ruff clean · **`441 passed`, `85.88%` coverage** (`tests/test_regression_guard.py` + `tests/test_audit_fixes.py` added) · `5/5 node --check` OK · `fuzzerllm doctor` `8/8 [OK]` · wheel clean (`0` `.pyc` files) · all grep audits `0`.
