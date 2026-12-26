# FuzzerLLM + Arena Next-Generation Academic SOTA Roadmap (M466 to M515)

Status: Reviewed and approved by Orchestrator. Sequenced after Arena v3 (M407 to M440) and Arena v4 Unified Studio (M441 to M465), except Wave 1 P0 correctness fixes (M466 to M473) which can run immediately across the compute fleet.

## Review Summary

This roadmap was drafted from a codebase-wide audit of `src/fuzzer_llm/` (281 Python files) and `arena/crates/` (4 Rust crates) crossed against 2024 to 2026 fuzzing research from USENIX Security, IEEE S&P, EuroS&P, ACM CCS, NDSS, ICSE, ISSTA, and MSR. Every item closes a verified gap in our current code rather than duplicating shipped features.

Priority distribution after orchestrator triage:

* P0 Must Have (19 milestones): M466 to M471, M474, M476 to M478, M482, M484 to M485, M491 to M493, M502 to M503, M508.
* P1 High ROI (21 milestones): M472 to M473, M475, M479 to M481, M483, M486 to M489, M494 to M495, M497, M500 to M501, M506, M509 to M512, M515.
* P2 Stretch / Optional External Infra (10 milestones): M490, M496, M498 to M499, M504 to M505, M507, M513 to M514.

Guardrails preserved across every wave:

1. `--dangerously-execute-created-code` remains mandatory for all live execution and replay.
2. Zero-network `bwrap` isolation stays mandatory for local fuzzing, coverage, and patch verification; KVM/Nyx (M499) and networked protocol fuzzing (M507) remain optional opt-in backends that never weaken default isolation.
3. `#![forbid(unsafe_code)]` stays mandatory across all Rust crates, and zero `dangerouslySetInnerHTML` stays mandatory across all web components.

## Wave Index

* [WAVE1_M466_M473_ARENA_CORRECTNESS_AND_SANDBOX.md](WAVE1_M466_M473_ARENA_CORRECTNESS_AND_SANDBOX.md): Fix P0 Rust Arena engine plumbing, dynamic coverage mounting, distributed `arena-agent` execution, gossip peer registration, hard `prlimit`/cgroup limits, bisect dispatch, and rich SARIF 2.1.0.
* [WAVE2_M474_M481_LSP_CKG_SLICING_AND_HARNESS_AGENTS.md](WAVE2_M474_M481_LSP_CKG_SLICING_AND_HARNESS_AGENTS.md): Hybrid LSP + tree-sitter CKG, multi-agent harness synthesis and compiler-error triage (HarnessAgent, PromeFuzz), function-level static slicing (FuzzSlice), and multi-step semantic-flow targeting (Lyso).
* [WAVE3_M482_M490_SMT_EVOLUTIONARY_GENERATORS_AND_SEED_MINING.md](WAVE3_M482_M490_SMT_EVOLUTIONARY_GENERATORS_AND_SEED_MINING.md): Real `z3-solver` SMT backend, hybrid concolic bridge, LLM semantic constraint solving (HLPFuzz), evolutionary Python input generators (G2FUZZ, ELFuzz, SeedMind), wild consumer/test mining (WildSync, NEXZZER), and bug-history mutators (IssueMut).
* [WAVE4_M491_M499_SCHEDULING_DIRECTED_FUZZING_AND_LIBAFL.md](WAVE4_M491_M499_SCHEDULING_DIRECTED_FUZZING_AND_LIBAFL.md): Closed-loop BandFuzz worker reallocation, UCB1 queue wiring, real lane-to-lane EnsembleCoordinator, FOX stochastic seed control, FishFuzz multi-target ranking, RustGo unsafe-block pruning, LibAFLGo benchmark plugin, LibAFL adapter, and optional Nyx snapshot backend.
* [WAVE5_M500_M507_ORACLES_AND_AGENTIC_REMEDIATION.md](WAVE5_M500_M507_ORACLES_AND_AGENTIC_REMEDIATION.md): Real stateful sequence and metamorphic oracles (Spec2SeqFuzz), AutoCodeRover-style autonomous crash-to-patch loop with polyglot verification, DUALLM CWE triage, RBZZER leak oracle, regression PR synthesis, and optional MBFuzzer protocol state machine.
* [WAVE6_M508_M515_BRANCH_COVERAGE_AND_POLYGLOT_PARITY.md](WAVE6_M508_M515_BRANCH_COVERAGE_AND_POLYGLOT_PARITY.md): Branch-level dynamic coverage, FuzzIntrospector importer, full runtime parity for Rust, Go, JS/TS, Kotlin, and Swift (fixing `FuzzTarget.swift` vs `fuzz_target.swift`), and an ablation benchmark suite.
