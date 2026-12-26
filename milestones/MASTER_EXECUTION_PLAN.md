# FuzzerLLM Master Execution Plan (77 Active Milestones)

Status: Approved and locked via `/grill-me`.
Baseline: Arena v3 (`M407` to `M440`) verified and committed at Checkpoint 0 (`1020/1020` pytest, `293/293` cargo tests, `0` clippy warnings, `0` TypeScript errors, `16/16` headless Brave visual shots clean).

## Phase 1: Arena Core Foundation and Live Brain (10 Milestones)

Target crates and files: `arena/crates/arena-core/`, `arena/crates/arena-runner/`, `arena/crates/arena-server/`, `arena/web/src/`.

- [x] M466: Fix `AflPpAdapter` telemetry and crash classification (`engines/aflpp.rs`, `scheduler.rs`). Poll `/work/afl-out/default/fuzzer_stats` directly from `WorkerPool` and map `saved_crashes` to crash events instead of `oom_count`.
- [x] M467: Fix `extra_ro_binds` and libFuzzer metric parsing in `SwiftFuzzAdapter`, `JsTsFuzzAdapter` (supporting transpiled `.ts`), and `KotlinFuzzAdapter` (`engines/{swift_fuzz,js_ts_fuzz,kotlin_fuzz}.rs`).
- [x] M468: Fix `collect_target_coverage_in_bwrap` in `coverage.rs` so C, C++, Rust, and Go execute real target binaries with `LLVM_PROFILE_FILE=/work/cov_%p.profraw` (or `go test -coverprofile`) over `/corpus` instead of inspecting an empty tempdir.
- [x] M471: Enforce hard CPU, memory, and PID limits inside `bwrap` via `prlimit` (`--as`, `--cpu`, `--nproc`) and optional user cgroup v2 scopes (`sandbox.rs`).
- [x] M472: Fix language-aware git bisect builds in `war_room.rs` and `crash_caps.rs` (C/C++ via `clang`/`cmake`/`make`, Rust via `cargo fuzz build`, Python direct in `bwrap`) and fix `routes.rs` `crash_replay` diagnostic label.
- [x] M473: Upgrade SARIF 2.1.0 export in `routes.rs` and `arena-core/src/crash.rs` with `locations[].physicalLocation` file/line regions, normalized stack `codeFlows`, and CWE rule metadata.
- [x] M491: Close the loop between `scheduler_bandit` (UCB1 / Thompson sampling) and live `WorkerPool` reallocation (`scheduler.rs`, `routes.rs`) so workers actually shift away from plateaued targets.
- [x] M492: Wire `queue_manager::select_next_items` (`FairTimeSlice`, `Ucb1Adaptive`, `ManualPin`) into live `WorkerPool` and `queue_routes.rs`.
- [x] M493: Fix `EnsembleCoordinator` wiring in `main.rs` and `ensemble.rs` so multi-lane targets use isolated per-lane `corpus_dir` and `import_dir` paths (including AFL++ `/work/afl-out/default/queue`) with real periodic cross-lane seed sync.
- [x] M508: Upgrade dynamic coverage and Arena UI overlays from line-only to branch-level coverage (`coverage.rs`, `python_coverage.rs`, `llvm_cov_feedback.py`, `CoverageView.tsx`) highlighting partially taken branches.

Phase 1 exit gate: full Cargo clippy + test, Vite typecheck + build, ruff + full pytest, self-fuzzing new parsers, and Phase 1 git checkpoint commit.

## Phase 2: Arena v4 Unified Studio (25 Milestones)

See [ARENA_V4_STUDIO_MASTER_PLAN.md](arena_v4_studio/ARENA_V4_STUDIO_MASTER_PLAN.md) (`M441` to `M465`):
- [x] Wave 1 (`M441` to `M447`): Rust Studio backend, two-tier safety guard, Python JSONL streaming bridge, OpenAPI contract.
- [x] Wave 2 (`M448` to `M453`): Dual-mode `Create` and `Arena` header switcher, unified mode-aware Left Rail, Studio and Ranking views.
- [x] Wave 3 (`M454` to `M459`): Workbench repair diffs, OSS-Fuzz bundle preview/export, closed-loop Improve Harness handoff, Load Past Run Folder.
- [x] Wave 4 (`M460` to `M465`): `fuzzerllm studio` CLI, legacy visualizer parity gate, 1440x900 headless Brave visual audit, 4-angle security audit, deprecation notice, Phase 2 git checkpoint commit.

Phase 2 (`M441` to `M465`) verified and ready for Checkpoint 2 commit.

## Phase 3: Core AI, Solvers, Oracles, AutoCodeRover, and Full 9-Language Parity (26 Milestones)

- [x] Wave A (`M474` to `M481`): Hybrid LSP (`clangd`, `rust-analyzer`, `gopls`, `pyright`) plus tree-sitter CKG, Kotlin/Swift tree-sitter CKG, wired `fake_def_guard.py` + Kotlin/Swift rules, HarnessAgent multi-agent Planner/Coder/Compiler-Triage loop, PromeFuzz API knowledge graph, FuzzSlice + Lyso SARIF alarm slicing and verification.
- [x] Wave B (`M482`, `M484` to `M489`): Real `z3-solver` BitVec SMT backend, HLPFuzz semantic constraint solving, evolutionary LLM-synthesized G2FUZZ and ELFuzz Python format generators run inside `bwrap`, SeedMind bootstrap loop, WildSync repo test-to-seed mining, NEXZZER dynamic `APIGraph`.
- [x] Wave C (`M494` to `M495`, `M497`, `M500` to `M503`, `M505` to `M506`): FOX stochastic control + FishFuzz multi-target ranking, RustGo unsafe-block and UTF-8 slicing targeting, repaired Stateful and Metamorphic executable oracles, RBZZER RSS leak-slope oracle, AutoCodeRover autonomous crash-to-patch loop + polyglot `bwrap` verification + regression test synthesis.
- [x] Wave D (`M509` to `M515`): FuzzIntrospector reachability importer, full 9-language runtime + coverage + minimization parity (Python, C, C++, Rust, Go, JS/TS, Kotlin Jazzer JVM, Swift `Package.swift` + `FuzzTarget.swift` fix), and reproducible end-to-end ablation benchmarks.

Phase 3 exit gate: full 9-language tests, self-fuzzing FuzzerLLM itself, ablation scorecard verified. Phase 3 ready for Checkpoint 3 commit.

## Phase 4: Wave E (rust-glass UI, M516 to M523) and Wave F (SOTA Frontier, M524 to M531)

- [x] Wave E (`M516` to `M523`): rust-glass interactive UI layer.
- [x] Wave F (`M524` to `M531`): SOTA frontier research integration.

## Phase 5: Wave G (M532 to M539, Academic SOTA and Live Forensics Surfacing)

- [x] M532: Wave G milestone.
- [x] M533: Wave G milestone.
- [x] M534: Wave G milestone.
- [x] M535: Wave G milestone.
- [x] M536: Wave G milestone.
- [x] M537: Wave G milestone.
- [x] M538: Wave G milestone.
- [x] M539: Wave G milestone.

## Phase 6: Wave H (M540 to M547, Closing Loops, Exploitability, Plateau Recovery, and Live Forensics UI)

- [x] M540: Wave H milestone.
- [x] M541: Wave H milestone.
- [x] M542: Wave H milestone.
- [x] M543: Wave H milestone.
- [x] M544: Wave H milestone.
- [x] M545: Wave H milestone.
- [x] M546: Wave H milestone.
- [x] M547: Wave H milestone.

## Phase 7: Wave I (M548 to M555, CLI Wiring, RedQueen I2S, FuzzBench Stats, Advisor UI, and Full Visual Audit)

- [x] M548: Wave I milestone.
- [x] M549: Wave I milestone.
- [x] M550: Wave I milestone.
- [x] M551: Wave I milestone.
- [x] M552: Wave I milestone.
- [x] M553: Wave I milestone.
- [x] M554: Wave I milestone.
- [x] M555: Wave I milestone.

## Phase 8: Wave J (M556 to M563, MOpt PSO, CFG Grammar Fuzzer, Repro Bundler, Coverage CI Gate, Grader v2, and Studio Polish)

- [x] M556: Wave J milestone.
- [x] M557: Wave J milestone.
- [x] M558: Wave J milestone.
- [x] M559: Wave J milestone.
- [x] M560: Wave J milestone.
- [x] M561: Wave J milestone.
- [x] M562: Wave J milestone.
- [x] M563: Wave J milestone.

## Phase 9: Wave K (M564 to M571, MOpt Live Wiring, Wave J CLI, Live StatSig, Beacon Pruner, Havoc Budget, Invariant Replay, Demo Seeder, and Self-Fuzz v2)

- [x] M564: Wave K milestone.
- [x] M565: Wave K milestone.
- [x] M566: Wave K milestone.
- [x] M567: Wave K milestone.
- [x] M568: Wave K milestone.
- [x] M569: Wave K milestone.
- [x] M570: Wave K milestone.
- [x] M571: Wave K milestone.

## Phase 10: Wave L (M572 to M579, AFLGo Harmonic Distance, Directed Cooling Schedule, MOpt Batch Telemetry, Structured Driver Linter, Unified Audit Exporter, Liquid-Glass Command Palette, Wave L CLI, and Self-Fuzz v3)

- [x] M572: AFLGo / FishFuzz harmonic distance-to-sink directed ranking (`harmonic_distance.py`).
- [x] M573: Rust simulated-annealing directed fuzzing schedule and distance map loader (`directed_schedule.rs`).
- [x] M574: Live MOpt batch yield ingestion and havoc budget bridge (`mopt_telemetry.rs`, `POST /api/v1/targets/{target_id}/mopt/batch`).
- [x] M575: Type-aware structured fuzz driver linter for C++, Rust, Python, and Go (`structured_driver_linter.py`).
- [x] M576: Unified executive audit exporter for SARIF v2.1.0, JUnit XML, and Markdown CI gates (`audit_report.py`).
- [x] M577: Interactive liquid-glass keyboard Command Palette (`Cmd+K` / `/`) in Arena and Studio (`CommandPalette.tsx`).
- [x] M578: Offline Wave L Typer CLI subcommands (`directed-rank`, `lint-harness`, `audit-export`).
- [x] M579: Adversarial self-fuzzing torture suite v3 across Wave L engines (`test_wave_l_self_fuzz.py`).

## Phase 11 Wave M (M580-M587)

### M580 - OSS-Fuzz Build Linter (`oss_fuzz_build_linter`)
Static analysis of OSS-Fuzz project bundles: validates build.sh, Dockerfile,
project.yaml, and .options files without executing any build scripts.

### M581 - Protocol Sniffer (`protocol_sniffer`)
Offline corpus profiling via content sniffing. Detects file formats (JSON, PNG,
PCAP, HAR, XML, etc.) and reports protocol distribution for seed prioritisation.

### M582 - Boundary Seed Generator (`boundary_seed_gen`)
Extracts boundary constraints from target source code (C/C++/Rust/Python/Go)
and synthesises deterministic edge-case seeds covering MIN/MAX/OFF-BY-ONE values.

### M583 - Wave M CLI Commands (`wave_m_cmd`)
Typer subcommands: `lint-oss-fuzz`, `sniff-corpus`, `gen-boundary-seeds`.
All offline, zero execution of untrusted code.

### M584 - Constraint Extractor Unit Tests
Comprehensive tests for constraint extraction across all supported languages
with boundary value verification and regression guards.

### M585 - Corpus Sniffer Integration Tests
End-to-end tests for protocol sniffing with mixed-format corpus directories,
verifying accurate format counts and graceful handling of unknown types.

### M586 - OSS-Fuzz Linter Rule Expansion
Additional lint rules for deprecated build patterns, missing sanitizer flags,
and non-standard project layout detection.

### M587 - Wave M CLI Smoke Tests
CliRunner-based integration tests covering all three Wave M subcommands with
temporary directories and synthetic input files.

## Phase 12: Wave N (M588-M595)

| ID | Title | Status |
|----|-------|--------|
| M588 | Metamorphic test harness generation | Done |
| M589 | Coverage frontier analysis | Done |
| M590 | Invariant replay hooks | Done |
| M591 | Differential oracle v1-v2 support | Done |
| M592 | Multi-language harness templates | Done |
| M593 | Frontier blocker summarization | Done |
| M594 | CLI subcommand registration | Done |
| M595 | Integration tests for Wave N commands | Done |

## Phase 12 Wave N (M588-M595)

- **M588**: Coverage frontier analysis and blocker identification
- **M589**: Metamorphic test harness generation for multiple languages
- **M590**: Invariant replay hooks for metamorphic testing
- **M591**: Call graph parsing and frontier computation
- **M592**: Differential oracle kind support (v1 vs v2)
- **M593**: Round-trip inverse function harness generation
- **M594**: Offline Typer CLI subcommands for metamorphic-harness and coverage-frontier
- **M595**: Integration tests and security matrix verification

## Phase 13: Wave O (M596 to M603)

Wave O extends grammar-based fuzzing and offline crash analysis with deterministic,
testable components that do not execute untrusted targets.

- M596: Define shared Wave O contracts, result schemas, and offline safety boundaries.
- M597: Add seed corpus feature extraction and structural normalization.
- M598: Implement CFG grammar inference and inferred grammar validation.
- M599: Add grammar-based seed generation and corpus expansion utilities.
- M600: Implement crash stack trace parsing and normalized signature extraction.
- M601: Add offline crash root cause classification and structured reporting.
- M602: Register offline CLI commands for grammar inference and crash classification.
- M603: Complete Wave O regression tests, documentation, and final integration checks.

## Phase 13: Wave O (M596 to M603, Rust Dict Mutator, STADS Chao1 Forecast, Corpus-to-CFG Inferer, CVSS/CWE Root-Cause Classifier, Forecast Routes, Forecast Card, Wave O CLI, and Self-Fuzz v6)

- [x] M596
- [x] M597
- [x] M598
- [x] M599
- [x] M600
- [x] M601
- [x] M602
- [x] M603

## Phase 14: Wave P (M604 to M611, Seed Genealogy DAG, Diff/ReDoS Oracle, Compile Repair Planner, Attack Surface Map, Genealogy Routes, CorpusHealthCard, Wave P CLI, and Self-Fuzz v7)

- [x] M604
- [x] M605
- [x] M606
- [x] M607
- [x] M608
- [x] M609
- [x] M610
- [x] M611

## Phase 15: Wave Q (M612 to M619, Rust ddmin Delta-Debugger, Campaign SLO Watchdog, Stateful API Sequence Generator, Hardened CI Workflow Synthesizer, SLO/ddmin Routes, SloWatchdogBanner, Wave Q CLI, and Self-Fuzz v8)
- [x] M612
- [x] M613
- [x] M614
- [x] M615
- [x] M616
- [x] M617
- [x] M618
- [x] M619

## Phase 17: Wave S (M628 to M635, AFL++ Hit-Count Bitmap, Crash Priority Queue, SimHash Corpus Clusterer, Build-System Flag Matrix, Triage Routes, CrashTriageBar, Wave S CLI, and Self-Fuzz v10)
- [x] M628
- [x] M629
- [x] M630
- [x] M631
- [x] M632
- [x] M633
- [x] M634
- [x] M635

## Explicitly Cut or Deferred

* Cut (7): `M499` (KVM/Nyx VM snapshots), `M498` (LibAFL crate rewrite), `M483` (SymCC/QSYM LLVM passes), `M507` (networked MBFuzzer), `M504` (DUALLM), `M496` (LibAFLGo paper comparison), `M490` (IssueMut).
* Deferred for later (2): `M469` to `M470` (multi-PC distributed `arena-agent` execution and gossip).

## Hard Safety and Delivery Invariants

1. `--dangerously-execute-created-code` stays mandatory for live execution and crash replay; `Create` mode in Studio operates safely without it.
2. Zero-network `bwrap` isolation, `#![forbid(unsafe_code)]` across all Rust crates, and zero `dangerouslySetInnerHTML` across all web components stay enforced.
3. AutoCodeRover never mutates user target repositories by default: patches are verified in isolated temp clones/worktrees inside `bwrap` and exported as ready-to-apply `.patch` + regression test + advisory bundles unless explicit opt-in `--apply-patch` is passed.

## Phase 18: Wave T (M636-M643)

- M636: RedQueen colorization and bridge.rs ETXTBSY fix.
- M637: Nautilus grammar subtree splicer.
- M638: Crash-to-regression-test generator.
- M639: Cross-campaign differential comparator.
- M640: Arena taint/grammar HTTP routes.
- M641: Interactive CrashTriageBar severity filter and Replay coverage_snapshots hydration.
- M642: wave_t_cmd offline CLI.
- M643: Self-Fuzz v11 and E2E tests.


## Phase 19 Wave U (M644-M651)

- M644: AFL-cmin greedy set-cover engine.
- M645: Structure-aware frame mutator.
- M646: Interprocedural call-graph and sink reachability ranker.
- M647: Multi-sanitizer log parser and canonical fingerprinter.
- M648: Arena cmin and frame-preview routes.
- M649: 1-to-1 rust-glass Fresnel CSS upgrade and CorpusCminCard.
- M650: wave_u_cmd offline CLI.
- M651: Self-Fuzz v12.

## Phase 20: Wave V (M652-M659)

- M652: `dict_auto_miner` - automatic dictionary mining and minimization.
- M653: EWMA/CUSUM `anomaly_detector` - streaming telemetry anomaly detection.
- M654: `harness_determinism_audit` - harness determinism and reproducibility audit.
- M655: `smart_seed_synthesizer` - structure-aware seed synthesis.
- M656: `anomaly_dict_routes` - API routes for anomalies and mined dictionaries.
- M657: `AnomalyWatchCard` in `OverviewView` - live anomaly watch UI.
- M658: `wave_v_cmd` offline CLI - offline Wave V command entrypoints.
- M659: Self-Fuzz v13 - end-to-end self-fuzzing validation wave.

## Phase 21: Wave W (M660-M667)

- M660: Add Wave W CLI command registration and command module wiring.
- M661: Expose core allocation scheduling controls and status reporting.
- M662: Add target capacity and throughput telemetry for scheduler decisions.
- M663: Wire CoreAllocationCard into NodesView with memoized target load data.
- M664: Use local host CPU capacity when sizing core allocation recommendations.
- M665: Cover Wave W command behavior with CLI tests.
- M666: Validate allocation cards, empty targets, and host capacity fallbacks.
- M667: Update execution tracking and verify frontend and Python test suites.

## Phase 22: Wave X (M668-M675)

- M668-M670: Add wave X CLI command registration and supporting command plumbing.
- M671-M673: Surface stopping-rule evidence and target execution context in CompareView.
- M674-M675: Validate integrations, run focused tests, and document wave X completion.

## Phase 23 Wave Y (M676-M683)

Wave Y completes UI compatibility and Wave Y CLI integration:
- M676: Normalize coverage target arrays for CompareView.
- M677: Mount CI gate health badges in comparison results.
- M678: Expose the letter grade alias in grader output.
- M679: Register Wave Y commands with the main CLI.
- M680: Verify coverage, crash severity, and stability summaries.
- M681: Verify grading compatibility for existing consumers.
- M682: Verify Wave Y command discovery and registration.
- M683: Record completion and hand off for release validation.

## Phase 24 Wave Z (M684-M691)

Wave Z completes M684 through M691 with ensemble novelty tracking, CLI command registration, and CoverageView integration. It adds deterministic lane novelty visualization, preserves existing coverage workflows, and keeps the Wave Z command group available through the main application entry point. Validation covers idempotent source updates, component rendering, and CLI wiring.

## Phase 25: Wave AA (M692-M699)

- M692: Add reusable campaign ROI and efficiency metrics to comparison views.
- M693: Surface execution throughput, coverage, and crash yield per worker.
- M694: Integrate Wave AA CLI commands into the main application entry point.
- M695: Add command registration and argument validation tests.
- M696: Verify ROI calculations with synthetic and recorded campaign results.
- M697: Validate comparative UI rendering and empty or partial result states.
- M698: Run targeted Python and frontend regression suites.
- M699: Document Wave AA outcomes and close the milestone checklist.

Completion gate: Wave AA commands and campaign ROI summaries work end to end with passing tests.

## Phase 26: Wave AB (M700-M707)

- M700-M701: Add throughput profiling and per-lane execution telemetry to seed synthesis.
- M702-M703: Add ensemble strategy status and stabilize coverage view layout.
- M704-M705: Wire Wave AB CLI commands and benchmark reporting.
- M706-M707: Add regression tests, validation gates, and release documentation.

## Phase 27: Wave AC (M708-M715)

Wave AC adds entropic-energy seed prioritization, introspector blocker analysis, and FuzzBench engine ranking:

- `call_seq_mutator.rs`: call-sequence-aware Rust mutator.
- `entropic_energy.rs`: entropic energy scoring for seeds.
- `introspector_blocker.py`: ranks LLVM introspector blocker functions.
- `fuzzbench_rank_sbom.py`: Friedman ranking of FuzzBench engines via scikit-posthocs import, plus deterministic corpus SBOM digesting.
- `seq_entropic_routes.rs`: Rust route table for sequence entropic energy.
- `EntropicEnergyCard.tsx`: web UI card showing entropic energy seeds.
- `wave_ac_cmd.py`: CLI registration for Wave AC commands.
- `test_wave_ac_self_fuzz.py`: self-fuzz and end-to-end verification tests.

## Phase 28: Wave AD (M716-M723)

- `crash_exploitability.rs`: exploitability scoring for crash triage.
- `rare_branch_mask.rs`: rare branch bitmask tracking for coverage guidance.
- `format_profiler.py`: input format profiling for structured fuzzing.
- `release_gate.py`: release gate checks driven by fuzzing signals.
- `wave_ad_routes.rs`: arena API routes for Wave AD endpoints.
- `CrashExploitabilityCard.tsx`: arena card rendering exploitability data.
- `wave_ad_cmd.py`: CLI command registration for Wave AD commands.
- `test_wave_ad_self_fuzz.py`: self fuzz verification for Wave AD.

## Phase 29: Wave AE (M724-M727)

Wave AE adds four E2E and HTTP/CLI contract test suites that lock in the
server's externally observable behaviour. All suites are offline and
deterministic, and they run as part of the standard `cargo test` invocation.

- **M724: Replay mode contract suite.** Verifies that replay mode refuses
  mutating campaign operations (for example `POST /api/v1/campaign/start`
  returns `403`), so a replay recording can never be accidentally driven
  forward.
- **M725: Analytics route contract suite.** Exercises every analytics route
  introduced across waves S through AD and asserts a `200 OK` response in
  replay mode for well formed bodies, catching route and wire format
  regressions early.
- **M726: HTTP and CLI contract suite.** Covers CLI argument validation
  (mutually exclusive modes, the explicit execute flag gate for `--manifest`
  and `--watch`) and the corresponding HTTP status codes surfaced by the
  router.
- **M727: Server E2E contract suite.** Boots the router against an in-memory
  store and walks representative request flows to confirm mode handling,
  auth configuration, and read only analytics endpoints behave as documented.

Verification:

    cargo clippy --manifest-path arena/Cargo.toml -p arena-server --all-targets -- -D warnings
    cargo test --manifest-path arena/Cargo.toml -p arena-server -- wave_ae_contract_tests


## Phase 30: Wave AF (M728 - M735)

- M728: `compcov_progress.rs` - deterministic comparison-coverage progress
  tracker that emits per-observation coverage deltas and progress snapshots.
- M729: `seed_pruner.rs` - comparison-guided seed pruning pass that drops
  redundant corpus entries while keeping unique coverage signatures.
- M730: `wave_af_routes.rs` - HTTP routes exposing comparison coverage
  progress, seed pruning runs, and self-fuzzing status to the arena.
- M731: `rustGlass.css` Fresnel bevel upgrade plus `CompCovProgressCard.tsx`
  - top plus left Fresnel bevel specular highlights, `--glass-sheen` hover
  sheen, sharper rim gradient stops, and an interactive comparison coverage
  progress card mounted in CoverageView right after EnsembleNoveltyCard.
- M732: `parser_self_fuzzer.py` - parser self-fuzzing driver that exercises
  grammar and byte-level parsers to surface crashes and coverage gaps.
- M733: `wave_af_cmd.py` - CLI command group for self-fuzz, comparison
  coverage reporting, and seed pruning.
- M734: `test_wave_af_self_fuzz.py` - unit and integration tests covering
  comparison coverage progress, seed pruning, parser self-fuzzing, and the
  Wave AF CLI wiring.
- M735: app.py registration of `register_wave_af_cmds` and general hardening
  of the Wave AF surface.

## Phase 31: Wave AG (M736-M741)

- M736: `arena-runner` `target_prioritizer.rs` live signal based target reprioritization.
- M737: `arena-server` `wave_ag_routes.rs` exposing `/api/v1/targets/reprioritize`.
- M738: `function_fuzzability.py` static function-level fuzzability scoring.
- M739: `wave_ag_cmd.py` CLI commands for fuzzability audit and target prioritization.
- M740: `test_wave_ag_self_fuzz.py` self-fuzz regression coverage.
- M741: Murmur top-15 fuzzability audit delivering ranked function targets.
