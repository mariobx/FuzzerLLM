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
