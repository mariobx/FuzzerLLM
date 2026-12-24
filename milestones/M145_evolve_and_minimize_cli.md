# M145: Wire `fuzzerllm evolve`, `--minimize-crashes`, and G2FUZZ Seed Synth CLI

## Goal
Extend `src/fuzzer_llm/cli/verify_cmd.py` with:
- `--minimize-crashes` (calls `validate_crash_result`, `deduplicate_validations`, and `minimize_crash_in_bwrap` inside `bwrap` on every `crash_candidate`, writing `reports/crash_validation.json`!)
- New `fuzzerllm evolve <run_dir> --dangerously-execute-created-code --src-dir <src> [--generations 3] [--model ...] [--api-base ...] [--g2fuzz-seeds]` wired cleanly in `cli/app.py`, using `collect_python_coverage_gaps`, `format_gap_prompt_block`, `build_coverage_mutation_plan`, and `evolve_harness`!

## Constraints
- Never execute generated code without explicit `--dangerously-execute-created-code`.
- Strictly use `SYSTEM_CONFIG.resolve_stage_llm_config(...)` for all LLM calls.
- Strict Ruff `E,F,I,UP,B,SIM`.
