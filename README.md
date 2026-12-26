The Studio exposes two modes that stay safe without the flag: Create mode and Replay mode. Both block mutating campaign routes with HTTP 403 rather than executing anything. The Arena shell carries a safety lock view for the same state, so the UI never hides whether live execution is enabled.

Boundaries are enforced in code rather than documentation. Memory safety comes from `#![forbid(unsafe_code)]` on all 4 Rust crates. The frontend is fully offline with no CDN and no raw HTML injection. The standalone `fuzzerllm view` visualizer stays decoupled from the `arena/` orchestration suite.

## Supported Languages and Backends

| Language | Backend / Engine |
| :--- | :--- |
| Python | `atheris` |
| C / C++ | `libfuzzer` / `aflpp` |
| Rust | `cargo-fuzz` + `arbitrary` / `libafl` |
| Go | `testing.F` |
| JavaScript / TypeScript | `jazzer-js` |
| Kotlin | `jazzer-jvm` |
| Swift | `libfuzzer` |

## Live Benchmark Scoreboards

All numbers below were measured in zero-network `bwrap` environments.

### Table 1: 5-target `fuzzerllm bench` (4s per trial)

| Target | Baseline Execs | FuzzerLLM Execs | Delta / Result |
| :--- | :--- | :--- | :--- |
| `magic_header` | 90,538 | 44,763 | 2.0x fewer |
| `stack_overflow` | 2,207 | 10 | 220x fewer |
| `integer_overflow` | 419 | 172 | 2.4x fewer |
| `stateful_protocol` | 14,132 | 26,074 | Both crash |
| `crc32_tlv` | 4.7M (Fail) | 4.5M (Fail) | Solved via `concolic_constraint_solver` |

The `crc32_tlv` IEEE CRC32 gate is solved in one seed through `fuzzerllm concolic-solve` (`concolic_constraint_solver`).

### Table 2: 3-way checksum ablation (`fuzzerllm ablation-bench`)

25,000 runs, `-seed=1337`, zero-net `bwrap`.

| Configuration | Crashed | Executions | Avg Latency |
| :--- | :--- | :--- | :--- |
| `empty_baseline` | `False` | 25,000 | 0.025s |
| `super_seeds` | `False` | 25,000 | 0.023s |
| `custom_mutator` (C11 `LLVMFuzzerCustomMutator`) | `True` | 5,487 | 0.021s (winner) |

## FuzzerLLM Arena v4 Unified Studio

The Arena is a distributed orchestration engine plus a single shell that covers both harness creation and campaign operation. The Rust workspace contains 4 crates (`arena-core`, `arena-runner`, `arena-server`, `arena-agent`) with 129 `.rs` files and 673 tests. The Axum server registers 116 `/api/v1/*` routes over 114 unique paths. The SPA is React 19 + TypeScript, embedded at build time, and runs with zero external CDN requests and zero `dangerouslySetInnerHTML`.

The Unified Create and Arena shell has 13 visually audited views at 1440x900. Create side: 4 tabs (`Studio`, `Ranking`, `Workbench`, `OSS-Fuzz`) plus the Arena safety lock view. Arena side: 8 tabs (`Overview`, `Queue`, `Coverage`, `Crashes`, `Corpus`, `Seed Synthesis`, `Compare`, `Nodes`). Styling is obsidian `rust-glass` frosted optics, with a dark obsidian glass surface and crimson and emerald semantic signals. The earlier Solid OLED surface toggle was removed.

Orchestration features:

- Persistent SQLite target queue with `--watch` folder monitoring, `fuzzerllm arena-queue`, a safe directory browser, a bounded parallel build pool, and 3 scheduling policies (`Fair Time-Slice`, `UCB1 Adaptive`, `Manual Pin`).
- 5 Hz real-time WebSocket telemetry, synchronized `uPlot` time-series charts, and Fuzz Introspector blocker overlays.
- Crash triage over deduplicated crashes, including real Python/Atheris tracebacks, with replay, minimization, git-bisect, CVSS/CWE advisory output, and root-cause diff generation.
- Entropic/AFLFast seed ranking plus a Seed Synthesis workbench running 4 engines (`branch_magic`, `concolic_crc32`, `grammar_infill`, `llm_g2fuzz`). Local BYOK provider settings live in a `0600` `secrets.env`; raw keys never leave the server.
- Distributed `arena-agent` workers, Prometheus scraping at `/api/v1/metrics/prometheus`, and zip-slip-safe `.tar.zst` exports.

## SOTA Engine Groups (through M741, Waves E through AG)

- Wave AF (`M728` to `M741`) adds LAF-Intel CompCov, a zero-loss seed pruner, rust-glass bevel optics, and `self-fuzz-parsers`.
- Wave AG (`M736` to `M741`) adds a dynamic target reprioritizer and a multi-language `rank-fuzzability` scorer.

The engine work shipped in waves E through AE and lands in one place per capability:

| Area | Shipped engines |
| :--- | :--- |
| Mutation and operator scheduling | MOpt PSO operator scheduling, AFLGo harmonic distance, FairFuzz rare-branch mutation masks |
| Feedback and energy | CmpLog/RedQueen colorization and I2S, Entropic rare-edge energy |
| Structure-aware generation | Nautilus grammar splicer, Syzkaller/FuzzGen stateful call-sequence mutator |
| Corpus reduction | AFL-cmin set-cover, header-preserving ddmin |
| Monitoring and scheduling | EWMA/CUSUM anomaly watchdog, starvation-free core scheduler |
| Campaign statistics | STADS Chao1 forecast and stopping rule, FuzzBench Friedman ranking, SHA-256 corpus SBOM, corpus format profiler |
| Crash and blocker triage | Microsoft `!exploitable` and ClusterFuzz exploitability plus SLA triage, Introspector blocker scoring |
| Release gating | SHA-256 signed release-readiness gate |

## CLI Command Groups (145 Subcommands)

Command names are unique across the whole Typer tree and the registry test fails if two collide.

Core synthesis and inspection: `fuzz`, `rank`, `view`, `doctor`, `audit`, `diff`, `compare`, `harness-template`, `score-roi`.

Sandboxed execution and verification, all requiring `--dangerously-execute-created-code`: `verify`, `evolve`, `build`, `arena`, `arena-queue`, `bench`, `ablation-bench`, `ab-bench`, `verify-c-patch`, `diff-oracle`, `replay-matrix`, `bisect-crash`. The commands `boost`, `patch`, and `minimize-corpus --binary`, plus the opt-in `fuzzerllm` entry point, also accept the same flag.

Seed, dictionary, concolic and mutator engineering: `branch-seeds`, `concolic-solve`, `cmin-set-cover`, `seed-lineage`, `protocol-seeds`, `grammar-seeds`, `seed-bank`, `super-corpus`, `mutate-corpus`, `rank-seeds`, `profile-corpus`, `corpus-health`, `minimize-corpus`, `pack-corpus`, `unpack-corpus`, `mine-dict`, `optimize-dict`, `custom-mutator`, `mine-contracts`.

Crash triage, remediation and knowledge base: `triage`, `cluster-crashes`, `normalize-stack`, `crash-kb`, `triage-exploit`, `root-cause`, `patch`, `synth-regression`, `bug-transfer`.

Scheduling, coverage, statistics and ensemble ops: `aflpp-plan`, `bandit-plan`, `operator-bandit`, `control-plan`, `sanitizer-matrix`, `plan-fleet`, `budget`, `coverage-ceiling`, `stat-compare`, `cov-feedback`, `cov-velocity`, `merge-cov`, `diff-lcov`, `campaign-health`, `campaign-trends`, `compare-db`, `monitor`, `boost`, `introspect`, `stateful`, `metamorphic`, `oracle`.

Enterprise CI/CD, SARIF and OSS-Fuzz: `oss-fuzz-export`, `oss-fuzz-pack`, `import-ossfuzz`, `lint-oss-fuzz`, `set-contact`, `audit-bundles`, `cifuzz`, `pr-fuzz`, `pr-surface`, `ci-gate`, `sla-gate`, `enrich-sarif`, `diff-sarif`, `sarif-pr-comment`, `campaign-report`, `security-bundle`, `audit-report`, `readiness`, `rust-audit`, `build-recipes`, `compile-check`, `grade-harness`, `arena-bridge`.

## Installation and Quickstart

### Python environment