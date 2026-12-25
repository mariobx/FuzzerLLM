# Wave 11 Milestones (`M249`–`M256`): SOTA Directed Solvers, Rust `unsafe` Fuzzing, Arena Enterprise Telemetry & Live Benchmarking

Grounded in 2025–2026 top-tier fuzzing literature:
- **Locus (ICSE '26)** — Agentic / intermediate predicate synthesis for directed greybox fuzzing
- **HLPFuzz (USENIX Security '25)** — Hybrid LLM/algebraic constraint solving for deep nested states
- **deepSURF (IEEE S&P '26)** — Rust `unsafe` / FFI boundary discovery and `cargo-fuzz` harness augmentation
- **ICSE-SEIP '26 & OSS-Fuzz-Gen** — Automated crash-to-false-crash triage and PoV patch verification inside Arena

## Milestone Checklist
- [ ] **M249:** Locus-Inspired Intermediate Predicate Extractor & Pure-Python/Z3 Branch-Constraint Solver (`src/fuzzer_llm/verification/branch_solver.py` + `tests/test_branch_solver.py`)
- [ ] **M250:** deepSURF-Inspired Rust `unsafe` & FFI Surface Scanner + `cargo-fuzz` Harness Synthesizer (`src/fuzzer_llm/ingestion/rust_unsafe_scanner.py` + `tests/test_rust_unsafe_scanner.py`)
- [ ] **M251:** Arena Enterprise Telemetry & Triage Upgrade — Zero-warning Rust workspace + `default_db_path` mkdir fix + Prometheus `/api/v1/metrics/prometheus` + live `/api/v1/crashes/{id}/triage` (wired to `M246` `FalseCrashReducer`) + `/api/v1/campaign/export` (`.tar.zst` reproducible archive) + Crash War Room UI triage badge & archive download
- [ ] **M252:** Live Multi-Lane Ensemble Fuzzing Proof (`tests/test_arena_ensemble_live.py` — real C ASan + UBSan dual-lane `bwrap` campaign verifying `EnsembleCoordinator` seed sync and dual-sanitizer crash capture)
- [ ] **M253:** Reproducible Sandboxed Fuzzing Micro-Benchmark Suite (`src/fuzzer_llm/benchmarks/arena_bench.py` + `src/fuzzer_llm/cli/bench_cmd.py` + `tests/test_arena_bench.py`) proving baseline vs FuzzerLLM seed-boosted time-to-bug & coverage deltas inside zero-network `bwrap`
- [ ] **M254:** Unified CLI Wiring for Wave 10/11 Capabilities (`fuzzerllm boost`, `fuzzerllm cifuzz`, `fuzzerllm stateful`, `fuzzerllm rust-audit`, `fuzzerllm bench`) + CLI integration tests (`tests/test_wave11_cli.py`)
- [ ] **M255:** Arena Prometheus, Crash Triage Bridge, Export Archive & Multi-Client WS Load Tests (`tests/test_arena_enterprise_live.py`)
- [ ] **M256:** Post-07:00 AM EST 4-Subagent Full-Repo Security/Architecture/UI/Hygiene Triage, Release Rebuild, Full Verification Gate & Final Report
