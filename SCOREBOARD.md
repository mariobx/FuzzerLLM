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
