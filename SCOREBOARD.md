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
| 0 | pending | — | — | — | — | — | — | — | — | — | Wiring `multilang_pipeline.py` + OSS rank audit |
