# Wave 13 Milestones (`M263`–`M268`): Differential Execution, Coverage-Gap Feedback, Headless TUI Monitor, OpenAPI Contract Parity & Full-Lifecycle E2E Showcase

## Milestone Checklist
- [ ] **M263:** Sandboxed Differential & Cross-Version Oracle Runner (`src/fuzzer_llm/oracles/differential_runner.py` + `tests/test_differential_runner.py`)
- [ ] **M264:** Coverage-Gap & Blocker-to-Seed Feedback Synthesizer (`src/fuzzer_llm/verification/coverage_feedback.py` + `tests/test_coverage_feedback.py`)
- [ ] **M265:** Headless Rich Terminal Arena Monitor & SQLite Inspector (`src/fuzzer_llm/cli/monitor_cmd.py` + `tests/test_monitor_cmd.py`)
- [ ] **M266:** Full-Lifecycle End-to-End Showcase Proof (`tests/test_end_to_end_showcase.py` — static ROI -> branch/range/grammar seeds -> live Arena `bwrap` crash -> triage -> `.tar.zst` -> crash clusterer -> live `bwrap` PoV patch verification -> CI gate!)
- [ ] **M267:** Arena `/api/v1/health` real `uptime_secs` + `/api/v1/info` capability endpoint + zero-warning Rust rebuild
- [ ] **M268:** Machine-Readable Arena OpenAPI 3.1 Spec (`arena/openapi.yaml`) + Automated 3-Way Contract Parity Test (`routes.rs` <-> `api.ts` <-> `openapi.yaml` in `tests/test_arena_openapi_contract.py`)
