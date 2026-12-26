# FuzzerLLM Architecture Reference

This document defines the canonical architecture for the `fuzzer_llm` Python package and the Arena v4 Rust/React workspace. Every count below reflects live-verified source state.

## 1. Canonical Python Package Layout (`src/fuzzer_llm/`, 377 `.py` modules)

| Package | Responsibility & Key Components |
|:---|:---|
| `ir/` | Declarative harness specifications and static-check Intermediate Representation (IR). |
| `ingestion/` | Tree-sitter CKG, filters, deterministic `priority_score` ranker, callgraph centrality, sink reachability analysis, blast radius scoring, build system detector, `compile_commands.json` parser, API contract miner, PR surface analyzer, security target scorer, target rank fusion, diff target selector, and Introspector blocker scorer. |
| `backends/` | 9-language static harness synthesis and validation: Python (Atheris), C/C++ (libFuzzer/AFL++), Rust (cargo-fuzz/LibAFL), Go (`testing.F`), JS/TS (Jazzer.js), Kotlin (Jazzer-JVM), and Swift (libFuzzer). |
| `verification/` | Static guards: anti-weakening, fake-def detection, lifecycle checks. Runtime: opt-in zero-network `bwrap` runners (`smoke_runner`, `sandbox_builder`, `evolve_loop`, `crash_validator`, `crash_replay_matrix`, `harness_ab_bench`). Corpus and input tooling: corpus clusterer, determinism audit, smart seed synthesizer, input type inferrer. Engines: `cmin_seed_ranker`, `corpus_profiler`, `dict_optimizer`, `fuzz_dictionary_miner`, `protocol_mutator_bank`, `structure_aware_mutator`, `branch_magic_extractor`. Benchmarks and audits: harness benchmark scorer, build instrumentation recipes, live bench verifier, executive audit bundle, format signature profiler. Scheduling: `cov_merger`, `llvm_cov_diff`, `campaign_controller`, `bandit_scheduler`, `mutation_feedback_scheduler`, `aflpp_ensemble_planner`, `sanitizer_matrix`, `campaign_budget`, `campaign_trends`, `fuzz_sla_gate`, `stack_normalizer`, `crash_dedup_db`. |
| `remediation/` | Cross-language crash root-cause analyzer (`root_cause_analyzer`), surgical unified-diff patch generator (`patch_verifier`), and regression test generator. |
| `export/` | OSS-Fuzz compliance packs (`oss_fuzz_dockerfile_synth`, `oss_fuzz_importer`), C11 `LLVMFuzzerCustomMutator` codegen, 8-language template bank, SARIF 2.1.0 enrichment (`sarif_enrichment`, `sarif_to_pr_comment`, `github_security_bundle`), crash cluster export, repro bundles, SHA-256 tar-slip-safe `corpus_bundle_packer`, and HTML/Markdown audit reports. |
| `benchmarks/` | Deterministic multi-target and 3-way ablation benchmarks (`arena_bench`, `seed_ablation_bench`) executed inside zero-network `bwrap`. FuzzBench export, Friedman ranker with SHA-256 corpus SBOM, and SHA-256 signed release gate. |
| `cli/` | 145 unique Typer subcommands across 63 CLI modules with zero duplicate command names (`app.py`, including `arena` with `--watch` and `arena-queue`) and JSON-stdin/stdout `arena-bridge` subprocess protocol. |
| `kb/` | Offline pure-Python Okapi BM25 rule packs bundled in wheel. |
| `visualizer/` | Standalone O(1)-RAM `aiohttp` + SSE pipeline visualizer (`fuzzerllm view`). Strictly decoupled from Arena. |

## 2. FuzzerLLM Arena v4 Unified Studio Workspace (`arena/`)

The Arena is a high-performance orchestration layer written in Rust (4 crates, 129 `.rs` files, 673 Rust tests) with a React 19 frontend (56 `.tsx` files). All Rust crates enforce `#![forbid(unsafe_code)]` and compile with 0 clippy warnings.

### Rust Crates

- Wave AF (`M728` to `M741`) adds LAF-Intel CompCov, a zero-loss seed pruner, rust-glass bevel optics, and `self-fuzz-parsers`.
- Wave AG (`M736` to `M741`) adds a dynamic target reprioritizer and a multi-language `rank-fuzzability` scorer.

`arena-core`: Manifest v1, WebSocket/REST schemas, bundled SQLite replay/diff store (`?mode=ro` for read-only analyzers), persistent SQLite Target Queue (`queue.rs`), BYOK `ProviderStore` (`providers.rs`) that keeps keys in a `0600` local `secrets.env` and exposes only a masked `key_hint`, PID-prefixed sanitizer with Python traceback crash parser (`crash.rs`), plateau/anomaly ring buffers, and crash dedup.

`arena-runner`: Zero-network `bwrap` worker pool, 9-language engine adapters, 9-language folder harness discovery, safe directory browser, bounded `BuildPool`, Fair Time-Slice / UCB1 / Manual Pin queue scheduler (`queue_manager.rs`), AFL++ StatsD UDP listener, multi-sanitizer corpus sync, canonical `.venv` Python symlink mounting for Atheris inside `bwrap`, a 4-engine Seed Synthesis bridge (`branch_magic`, `concolic_crc32`, `grammar_infill`, `llm_g2fuzz`), and `PythonBridge` (`arena-bridge`) with Linux `ETXTBSY` spawn retry and automatic `.venv/bin/fuzzerllm` ancestor discovery. The runner also carries Wave F through AD SOTA engines: MOpt PSO, AFLGo harmonic distance, RedQueen colorization, Nautilus grammar splicer, AFL-cmin set-cover, frame mutator, dict auto-miner, EWMA anomaly detector, concolic branch hints, core scheduler, mutation recipes, STADS stopping rule, hybrid crossover, CI policy gate, bitmap novelty, repro manifests, Simpson diversity, campaign ROI, throughput profiler, header-preserving ddmin, call-sequence mutator, Entropic rare-edge energy, crash exploitability and SLA triage, and FairFuzz rare-branch mask.

`arena-server`: Single-binary `axum` server with modular routers (`routes.rs`, `queue_routes.rs`, `providers_routes.rs`) covering 116 `/api/v1/*` route registrations across 114 unique paths. Provides a 5 Hz WebSocket hub with queue and synthesis progress events, constant-time Bearer/WS auth, Prometheus metrics, zip-slip-safe `.tar.zst` export, Replay-mode HTTP 403 write guards (read-only compute analytics still allowed), and an embedded React 19 SPA via `rust-embed`.

`arena-agent`: Distributed remote Linux `bwrap` worker daemon with SHA-256 bundle sync and corpus gossip. Multi-PC rollout milestones `M469` through `M470` are deferred.

### Web Frontend (`arena/web/`)

Stack: React 19, TypeScript, Radix UI, TanStack Table, synchronized `uPlot`, token-themed `ECharts`. The design system uses an obsidian `rust-glass` liquid glass optics theme.

Views (13 total):

| Mode | Views |
|:---|:---|
| Create mode | Studio, Ranking, Workbench, OSS-Fuzz, Arena safety lock |
| Arena mode | Overview, Queue, Coverage, Crashes, Corpus, Seed Synthesis, Compare, Nodes |

Layout: collapsible workspace rail and a Glass / Solid OLED surface toggle. Performance target is 60fps rendering for live dashboards. Security constraints: zero CDN URLs, zero `dangerouslySetInnerHTML`, and zero raw hex literals in views. All colors come from design tokens.

## 3. Architectural Invariants & Security

Execution isolation: all live execution runs inside zero-network `bwrap` using `--unshare-all --unshare-net --die-with-parent --cap-drop ALL --clearenv`.

The safety gate: default CLI commands are strictly zero target execution. Execution of generated code requires a double opt-in `--dangerously-execute-created-code` gate, enforced in both Python CLIs and compiled Rust binaries (`fuzzerllm-arena`, `arena-agent`).

Read-only analyzers: SQLite databases are opened with `?mode=ro` to prevent accidental mutation during analysis passes.

Decoupling: `src/fuzzer_llm/visualizer/` is a standalone tool and must remain 100% separate from the `arena/` workspace. No shared imports, no cross-references.

Portability: machine-agnostic with zero hardcoded personal paths, hosts, or secrets. PEP 561 compliant (`py.typed`).

## 4. Legacy v1 Compatibility

The following packages are retained solely for compatibility with existing Python-only tests. No new development should target these.

| Legacy Package | Replaced By |
|:---|:---|
| `intermediate_representation/` -> | `ir/` |
| `target_ingestion/` -> | `ingestion/` |
| `verification_engine/` -> | `verification/` |
| `code_generation/` -> | `export/` & `backends/` |
| `harness_synthesis/` -> | `backends/` & `multilang_pipeline.py` |