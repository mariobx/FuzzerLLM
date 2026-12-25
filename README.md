# FuzzerLLM

**FuzzerLLM** is a multi-language, static-verified fuzzing harness generator powered by DSPy and a 93-CLI SOTA security toolkit. It features the **FuzzerLLM Arena**, a high-performance command center built with 4 Rust crates and a React 19 frontend for live multi-core and distributed fuzzing orchestration.

## Security Model

FuzzerLLM is designed with a "Security-First" architecture to prevent the execution of untrusted, LLM-generated code.

### Zero-Execution Default
Core synthesis and static analysis commands **never** execute target code or generated harnesses. This includes:
`fuzz`, `rank`, `audit`, `diff`, `triage`, `oss-fuzz-export`, `oss-fuzz-pack`, `branch-seeds`, `aflpp-plan`, `concolic-solve`, `cmin-set-cover`, `seed-lineage`, `stat-compare`, `coverage-ceiling`, `campaign-report`, and `view`.

### Double Opt-In Sandboxed Execution
All live-execution commands and the compiled Rust binaries (`fuzzerllm-arena`, `arena-agent`) strictly refuse execution without the `--dangerously-execute-created-code` flag. All execution is confined inside a zero-network `bwrap` sandbox:
`--unshare-all --unshare-net --die-with-parent --cap-drop ALL --clearenv`

### Hardened Boundaries
*   **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across all 4 Rust crates.
*   **Frontend Isolation:** 100% offline Arena React SPA (zero CDN, zero `dangerouslySetInnerHTML`).
*   **Architectural Separation:** Strict decoupling between the `fuzzerllm view` standalone visualizer and the `arena/` orchestration suite.

## Supported Languages & Backends

| Language | Backend / Engine |
| :--- | :--- |
| **Python** | `atheris` |
| **C / C++** | `libfuzzer` / `aflpp` |
| **Rust** | `cargo-fuzz` + `arbitrary` / `libafl` |
| **Go** | `testing.F` |
| **JavaScript / TypeScript** | `jazzer-js` |
| **Kotlin** | `jazzer-jvm` |
| **Swift** | `libfuzzer` |

## Live Benchmark Scoreboards
*Measured in zero-network `bwrap` environments.*

### Table 1 — 5-Target `fuzzerllm bench` (`4s` per trial)

| Target | Baseline Execs | FuzzerLLM Execs | Delta / Result |
| :--- | :--- | :--- | :--- |
| `magic_header` | 90,538 | 44,763 | **2.0× fewer** |
| `stack_overflow` | 2,207 | 10 | **220× fewer** |
| `integer_overflow` | 419 | 172 | **2.4× fewer** |
| `stateful_protocol` | 14,132 | 26,074 | Both crash |
| `crc32_tlv` | 4.7M (Fail) | 4.5M (Fail) | Solved via `concolic_constraint_solver` |

*Note: crc32_tlv's IEEE CRC32 gate is solved in 1 seed via fuzzerllm concolic-solve (concolic_constraint_solver).*

### Table 2 — 3-Way Checksum Ablation (`fuzzerllm ablation-bench`)
*25,000 runs, `-seed=1337`, zero-net `bwrap`*

| Configuration | Crashed | Executions | Avg Latency |
| :--- | :--- | :--- | :--- |
| `empty_baseline` | `False` | 25,000 | 0.025s |
| `super_seeds` | `False` | 25,000 | 0.023s |
| **`custom_mutator` (C11 `LLVMFuzzerCustomMutator`)** | **`True`** | **5,487** | **0.021s (Winner)** |

## FuzzerLLM Arena (Rust + React Command Center)

The Arena is a distributed orchestration engine comprising 4 Rust crates (`arena-core`, `arena-runner`, `arena-server`, `arena-agent`) and 35 OpenAPI 3.1-verified paths (36 REST + WebSocket operations).

*   **Live Telemetry:** 5 Hz real-time updates via WebSocket.
*   **Fuzz Introspector:** Integrated blocker overlay for coverage gaps.
*   **Crash War Room:** Replay, minimize, git-bisect, and 1-click CVSS/CWE Security Advisory & Root-Cause Patch Diff.
*   **Corpus Workbench:** Entropic/AFLFast Seed Energy Ranker + 1-click Static Branch-Magic Seed Synthesis.
*   **Fleet Topology:** UCB1 Bandit Core Power Scheduler for distributed `arena-agent` workers.
*   **Observability:** Prometheus `/api/v1/metrics/prometheus` endpoint.
*   **Data Integrity:** Zip-slip-safe `.tar.zst` campaign exports.

## CLI Command Groups (93 Subcommands)

*   **Core Synthesis & Inspection:** `fuzz`, `rank`, `view`, `doctor`, `audit`, `diff`, `compare`, `harness-template`, `score-roi`
*   **Sandboxed Execution & Verification (`--dangerously-execute-created-code`):** `verify`, `evolve`, `build`, `arena`, `bench`, `ablation-bench`, `ab-bench`, `verify-c-patch`, `diff-oracle`, `replay-matrix`, `bisect-crash`. Note: `boost`, `patch`, `minimize-corpus --binary`, and opt-in `fuzz` also accept `--dangerously-execute-created-code`.
*   **Seed, Dictionary, Concolic & Mutator Engineering:** `branch-seeds`, `concolic-solve`, `cmin-set-cover`, `seed-lineage`, `protocol-seeds`, `grammar-seeds`, `seed-bank`, `super-corpus`, `mutate-corpus`, `rank-seeds`, `profile-corpus`, `corpus-health`, `minimize-corpus`, `pack-corpus`, `unpack-corpus`, `mine-dict`, `optimize-dict`, `custom-mutator`, `mine-contracts`
*   **Crash Triage, Remediation & Knowledge Base:** `triage`, `cluster-crashes`, `normalize-stack`, `crash-kb`, `triage-exploit`, `root-cause`, `patch`, `synth-regression`, `bug-transfer`
*   **Scheduling, Coverage, Statistics & Ensemble Ops:** `aflpp-plan`, `bandit-plan`, `operator-bandit`, `control-plan`, `sanitizer-matrix`, `plan-fleet`, `budget`, `coverage-ceiling`, `stat-compare`, `cov-feedback`, `cov-velocity`, `merge-cov`, `diff-lcov`, `campaign-health`, `campaign-trends`, `compare-db`, `monitor`, `boost`, `introspect`, `stateful`, `metamorphic`, `oracle`
*   **Enterprise CI/CD, SARIF & OSS-Fuzz:** `oss-fuzz-export`, `oss-fuzz-pack`, `import-ossfuzz`, `lint-oss-fuzz`, `set-contact`, `audit-bundles`, `cifuzz`, `pr-fuzz`, `pr-surface`, `ci-gate`, `sla-gate`, `enrich-sarif`, `diff-sarif`, `sarif-pr-comment`, `campaign-report`, `security-bundle`, `audit-report`, `readiness`, `rust-audit`, `build-recipes`, `compile-check`, `grade-harness`, `arena-bridge`

## Installation & Quickstart

### Python Environment
```bash
uv pip install -e ".[dev]"
# For Atheris support
uv pip install -e ".[atheris]"
```

### Arena Build
```bash
cd arena/web && npm ci && npm run build && cd ..
cargo build --release --bin fuzzerllm-arena --bin arena-agent
```

### Quickstart Workflow
```bash
fuzzerllm doctor
fuzzerllm rank --src-dir ./target_dir
fuzzerllm fuzz --src-dir ./target_dir
fuzzerllm view ./output/run_YYYY-MM-DD_HH-MM-SS
fuzzerllm arena ./manifest.json --dangerously-execute-created-code
```

## Development Verification & License

### Python & JS Verification
```bash
ruff check src tests
pytest -v
node --check src/fuzzer_llm/visualizer/static/*.js
cd arena/web && npm run typecheck && npm run build
```

### Rust Verification
```bash
cd arena && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

**Architecture Documentation:** [`src/fuzzer_llm/ARCHITECTURE.md`](src/fuzzer_llm/ARCHITECTURE.md)  
**License:** [`LICENSE`](LICENSE) (MITNC-1.0)
