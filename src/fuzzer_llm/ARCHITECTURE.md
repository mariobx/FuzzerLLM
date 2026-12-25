# FuzzerLLM Architecture Reference

This document defines the canonical architecture for the `fuzzer_llm` Python package and the `arena` Rust/React workspace.

## 1. Canonical Python Package Layout (`src/fuzzer_llm/`)

| Package | Responsibility & Key Components |
|:---|:---|
| `ir/` | Declarative harness specifications and static-check Intermediate Representation (IR). |
| `ingestion/` | Tree-sitter CKG, filters, deterministic `priority_score` ranker, callgraph centrality, build-system detector, `compile_commands.json` parser, API contract miner, PR surface analyzer, and security target scorer. |
| `backends/` | 9-language static harness synthesis & validation: Python (Atheris), C/C++ (libFuzzer/AFL++), Rust (cargo-fuzz/LibAFL), Go (`testing.F`), JS/TS (Jazzer.js), Kotlin (Jazzer-JVM), and Swift (libFuzzer). |
| `verification/` | **Static:** Anti-weakening/fake-def/lifecycle guards. **Runtime:** Opt-in zero-network `bwrap` runners (`smoke_runner`, `sandbox_builder`, `evolve_loop`, `crash_validator`, `crash_replay_matrix`, `harness_ab_bench`). **Engines:** `cmin_seed_ranker`, `corpus_profiler`, `dict_optimizer`, `fuzz_dictionary_miner`, `protocol_mutator_bank`, `structure_aware_mutator`, `branch_magic_extractor`. **Scheduling:** `cov_merger`, `llvm_cov_diff`, `campaign_controller`, `bandit_scheduler`, `mutation_feedback_scheduler`, `aflpp_ensemble_planner`, `sanitizer_matrix`, `campaign_budget`, `campaign_trends`, `fuzz_sla_gate`, `stack_normalizer`, `crash_dedup_db`. |
| `remediation/` | Cross-language crash root-cause analyzer (`root_cause_analyzer`) and surgical unified-diff patch generator (`patch_verifier`). |
| `export/` | Portable harness bundles, OSS-Fuzz compliance (`oss_fuzz_dockerfile_synth`, `oss_fuzz_importer`), C11 `LLVMFuzzerCustomMutator` codegen, 8-language template bank, SARIF 2.1.0 enrichment (`sarif_enrichment`, `sarif_to_pr_comment`, `github_security_bundle`), SHA-256 tar-slip-safe `corpus_bundle_packer`, and HTML/Markdown audit reports. |
| `benchmarks/` | Deterministic multi-target & 3-way ablation benchmarks (`arena_bench`, `seed_ablation_bench`) executed inside zero-network `bwrap`. |
| `cli/` | 94 Typer subcommands (`app.py`, including `arena` with `--watch` and `arena-queue`) and JSON-stdin/stdout `arena-bridge` subprocess protocol. |
| `kb/` | Offline pure-Python Okapi BM25 rule packs bundled in wheel. |
| `visualizer/` | Standalone O(1)-RAM `aiohttp` + SSE pipeline visualizer (`fuzzerllm view`). **Strictly decoupled from Arena.** |

## 2. FuzzerLLM Arena Workspace (`arena/`)

The Arena is a high-performance orchestration layer written in Rust with a React frontend.

### Rust Crates
- **`arena-core`**: Manifest v1, WebSocket/REST schemas, bundled SQLite replay/diff store, plateau/anomaly ring buffers, and crash dedup. Adds a persistent SQLite Target Queue (`queue.rs`), a BYOK `ProviderStore` (`providers.rs`) that keeps keys in a `0600` local `secrets.env` and exposes only a masked `key_hint`, and a PID-prefixed sanitizer with a Python traceback crash parser (`crash.rs`). Implements `#![forbid(unsafe_code)]`.
- **`arena-runner`**: Zero-network `bwrap` worker pool, 9-language engine adapters, 9-language folder harness discovery, safe directory browser, bounded `BuildPool`, Fair Time-Slice / UCB1 / Manual Pin queue scheduler (`queue_manager.rs`), AFL++ StatsD UDP listener, multi-sanitizer corpus sync, canonical `.venv` Python symlink mounting for Atheris inside `bwrap`, a 4-engine Seed Synthesis bridge (`branch_magic`, `concolic_crc32`, `grammar_infill`, `llm_g2fuzz`), and `PythonBridge` (`arena-bridge`) with automatic `.venv/bin/fuzzerllm` ancestor discovery.
- **`arena-server`**: Single-binary `axum` server with modular routers (`routes.rs`, `queue_routes.rs`, `providers_routes.rs`) covering 49 OpenAPI 3.1-verified paths. Provides a 5 Hz WebSocket hub with queue and synthesis progress events, constant-time Bearer/WS auth, Prometheus metrics, zip-slip-safe `.tar.zst` export, and an embedded React 19 SPA via `rust-embed`.
- **`arena-agent`**: Distributed remote Linux `bwrap` worker daemon with SHA-256 bundle sync and corpus gossip.

### Web Frontend (`arena/web/`)
- **Stack**: React 19, TypeScript, `@radix-ui/themes`, `@liqui-design/glass`, `lucide-react`, `@tanstack/react-table`, synchronized `uPlot`, and token-themed `ECharts`.
- **Views**: 8 views (`Overview`, `Queue`, `Coverage`, `Crashes`, `Corpus`, `Seed Synthesis`, `Compare`, `Nodes`).
- **Layout**: Collapsible workspace rail and a Glass / Solid OLED surface toggle.
- **Performance**: 60fps rendering for live dashboards.
- **Security**: Zero CDN dependencies, zero `dangerouslySetInnerHTML`, and zero hardcoded hex colors in views. All colors come from design tokens.

## 3. Architectural Invariants & Security

- **Execution Isolation**: All live execution runs inside zero-network `bwrap` using:
  `--unshare-all --unshare-net --die-with-parent --cap-drop ALL --clearenv`.
- **The Safety Gate**: Default CLI commands are strictly zero target execution. Execution of generated code requires a double opt-in `--dangerously-execute-created-code` gate, enforced in both Python CLIs and compiled Rust binaries (`fuzzerllm-arena`, `arena-agent`).
- **Decoupling**: `src/fuzzer_llm/visualizer/` is a standalone tool and must remain 100% separate from the `arena/` workspace.
- **Portability**: Machine-agnostic; zero hardcoded personal paths, hosts, or secrets. PEP 561 compliant (`py.typed`).

## 4. Legacy v1 Compatibility

The following packages are retained solely for compatibility with existing Python-only tests. No new development should target these.

- `intermediate_representation/` $\rightarrow$ `ir/`
- `target_ingestion/` $\rightarrow$ `ingestion/`
- `verification_engine/` $\rightarrow$ `verification/`
- `code_generation/` $\rightarrow$ `export/` & `backends/`
- `harness_synthesis/` $\rightarrow$ `backends/` & `multilang_pipeline.py`
