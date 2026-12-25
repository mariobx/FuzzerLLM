# Wave 10: Continuous Analytics, Directed PR Fuzzing & 2025–2026 SOTA Engine (`M243`–`M248`)

| ID | Milestone | Research / Industry Basis | Deliverable | Verification Gate |
|---|---|---|---|---|
| `M243` | **SimHash Corpus Analytics & Non-Mutating Distillation** | LibAFL / OSS-Fuzz Corpus Hygiene | `src/fuzzer_llm/verification/corpus_analytics.py` + `fuzzerllm corpus-health --analytics --distill-out` | `tests/test_corpus_analytics.py` + `tests/test_wave9_cli.py` |
| `M244` | **Git-Diff Directed PR Fuzzing Planner** | CIFuzz / ClusterFuzzLite + RamFuzz ASE '26 | `src/fuzzer_llm/ingestion/pr_diff_fuzzer.py` + `fuzzerllm pr-fuzz` CLI | `tests/test_pr_diff_fuzzer.py` (including live temp git repo diff!) |
| `M245` | **Stateful API Transition-Graph Harness Synthesizer** | Stateful Greybox Fuzzing | `src/fuzzer_llm/oracles/stateful_fuzzer.py` | `tests/test_stateful_fuzzer.py` (Python/C++/Rust/Go state-machine harnesses + AST validation) |
| `M246` | **`FalseCrashReducer` Context-Aware Crash Validator** | OSS-Fuzz-Gen *FalseCrashReducer* (2025/2026) | `src/fuzzer_llm/verification/false_crash_reducer.py` | `tests/test_false_crash_reducer.py` (distinguishes real target bugs vs harness misuse + emits harness guards) |
| `M247` | **Structure-Aware Custom Mutator Bank (`LLVMFuzzerCustomMutator` + Atheris)** | Structure-Aware & Checksum-Preserving Fuzzing | `src/fuzzer_llm/export/structured_mutator_bank.py` | `tests/test_structured_mutator_bank.py` (compiles & runs real C `LLVMFuzzerCustomMutator` in `bwrap`!) |
| `M248` | **Hardened CIFuzz / Arena PR-Fuzzing GitHub Actions Workflow Generator** | ClusterFuzzLite / SARIF Code Scanning | `src/fuzzer_llm/export/cifuzz_workflow.py` | `tests/test_cifuzz_workflow.py` (valid YAML, zero hardcoded secrets, SARIF + PR comment + corpus cache) |
