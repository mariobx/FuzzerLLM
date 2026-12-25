# Waves 8 & 9: Arena Production Hardening & 2025–2026 SOTA Fuzzing Capabilities (`M233`–`M242`)

Autonomous overnight expansion designed to harden **FuzzerLLM Arena** to release-grade reliability and integrate breakthrough 2025–2026 fuzzing research (G2FUZZ USENIX Security '25, HLPFuzz USENIX Security '25, RamFuzz ASE '26, ICSE-SEIP '26 Agentic PoV Patch Verification, and Metamorphic/Differential Oracle Synthesis).

---

## Wave 8 — Arena Production Hardening, Diff UI & Multi-Language Live Proofs

| ID | Milestone | Deliverable | Verification Gate |
|---|---|---|---|
| `M233` | **Arena Full-Stack Wiring & Zero-Warning Workspace** | Fix `main.rs` pool shadowing + bundle prebuild + CrashSummary severity; wire `routes.rs` to live `WorkerPool`/`CampaignStore`/`PythonBridge`/`AgentHub`; fix `scheduler.rs` corpus/crash path remapping + PID + `/proc` sampling; clean ALL workspace clippy warnings to zero | `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` + live `tests/test_arena_e2e.py` + `tests/test_arena_distributed.py` |
| `M234` | **SQLite Campaign Comparison & Regression Diff UI** | `arena/web/src/views/CompareView.tsx` wired into `App.tsx` + `TopBar.tsx` (6th tab: `Compare`) showing side-by-side KPI deltas + ECharts regression bar chart + persisted SQLite campaign ledger | `cd arena/web && npm run typecheck && npm run build` + embedded release binary check |
| `M235` | **Multi-Language Live `bwrap` Arena Proof** | `tests/test_arena_multilang_live.py` proving live zero-network `bwrap` execution & telemetry streaming in Arena across C, C++, Python, Go, and JS/TS targets | `.venv/bin/pytest -v tests/test_arena_multilang_live.py` |
| `M236` | **One-Command Arena Build & Doctor Readiness** | `scripts/build_arena.sh`, `fuzzerllm arena --build`, and Arena toolchain/binary health checks in `fuzzerllm doctor` | `ruff check` + `pytest` + `fuzzerllm doctor` live check |

---

## Wave 9 — 2025–2026 SOTA Fuzzing Research Engine

| ID | Milestone | Research Basis | Deliverable | Verification Gate |
|---|---|---|---|---|
| `M237` | **Agentic Crash Root-Cause & Sandboxed PoV Patch Verifier** | ICSE-SEIP 2026 (*Agentic Vulnerability Remediation in OSS-Fuzz*) | `src/fuzzer_llm/remediation/patch_verifier.py` + `src/fuzzer_llm/cli/patch_cmd.py` (`fuzzerllm patch`): deterministic CWE/CVSS triage, isolated temp source patching, `bwrap`-gated before/after PoV crash verification + regression check, Markdown/JSON/SARIF remediation report | Live C `bwrap` before/after PoV patch proof in `tests/test_patch_verifier.py` |
| `M238` | **G2FUZZ Sandboxed Python Seed-Generator Engine** | G2FUZZ (USENIX Security 2025) | `src/fuzzer_llm/verification/g2fuzz_generator.py` + `arena_bridge.py` integration: synthesizes & runs Python seed-generator scripts inside zero-network `bwrap` (with deterministic blocker-literal fallback bank for offline mode), validates entropy & dedupes SHA-256 seeds | Live `bwrap` generator proof in `tests/test_g2fuzz_generator.py` |
| `M239` | **Differential & Metamorphic Oracle Synthesizer** | Metamorphic & Differential Fuzzing | `src/fuzzer_llm/oracles/metamorphic.py` + `src/fuzzer_llm/cli/oracle_cmd.py` (`fuzzerllm oracle`): detects round-trip pairs (`encode`/`decode`, `serialize`/`deserialize`, `compress`/`decompress`, `parse`/`format`) & idempotent APIs across Python/C/Go/Rust/JS and emits ready-to-fuzz oracle harnesses | `tests/test_metamorphic_oracles.py` (all 5 languages + AST validity) |
| `M240` | **HLPFuzz / RamFuzz Spatial Range-Violation & Branch-Constraint Analyzer** | HLPFuzz (USENIX '25) & RamFuzz (ASE '26) | `src/fuzzer_llm/ingestion/range_violation.py`: extracts buffer/bounds sinks, integer-overflow/sign-conversion hazards, multi-condition magic checks, hybrid centrality scores, and boundary-violation seed hints (`0`, `-1`, `INT_MAX`, `len±1`) | `tests/test_range_violation.py` |
| `M241` | **Closed-Loop G2FUZZ Plateau-Break Arena E2E Proof** | G2FUZZ + Fuzz Introspector | `tests/test_arena_g2fuzz_loop.py`: real C target with multi-byte magic/checksum blocker inside Arena -> G2FUZZ seed generation -> live `/api/v1/corpus/{t}/inject` -> proves real coverage edges jump! | `.venv/bin/pytest -v tests/test_arena_g2fuzz_loop.py` |
| `M242` | **Full-Stack Embedded SPA, WS 5 Hz & REST Contract Suite** | Production Reliability | `tests/test_arena_spa_contract.py`: boots real release `fuzzerllm-arena`, verifies embedded SPA CSP + zero CDN + zero `dangerouslySetInnerHTML`, verifies real 5 Hz `/ws` `TelemetryBatch` frames, verifies every REST endpoint schema against `api.ts`, and runs headless browser check when available | `.venv/bin/pytest -v tests/test_arena_spa_contract.py` |
