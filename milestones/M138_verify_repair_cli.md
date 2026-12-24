# M138: Wire Closed-Loop Smoke Repair into `fuzzerllm verify --repair`

## Goal
Extend `src/fuzzer_llm/cli/verify_cmd.py` with opt-in `--repair` (`--repair-model`, `--api-base`, `--max-repairs 2`) calling `run_smoke_repair_loop(...)` from `smoke_repair.py` so any `harness_defect`, `instrumentation_blind`, or `oracle_too_strict` caught inside `bwrap` is automatically fed to the LLM, repaired in place, and re-verified inside `bwrap`.

## Constraints
- Default `--repair` is `False` (zero LLM calls unless explicitly requested).
- Uses `format_runtime_feedback_for_repair(...)` + `build_coverage_mutation_plan(...)` as repair context.
- Never modifies `src_dir` target source; only repairs the generated harness bundle (`atheris_harness.py` / `fuzz.dict`).
- Zero hardcoded models/keys/paths; uses `SYSTEM_CONFIG` / `--api-base`.
