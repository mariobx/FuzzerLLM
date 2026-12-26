# MILESTONES

> [!NOTE]
> This is a pointer file. Archived history lives at `.archive/milestones-v0.3/MILESTONES.md`.
> Full tracking lives in `milestones/MASTER_EXECUTION_PLAN.md` and `milestones/INDEX.md`.

## Shipped Scope

`M12` through `M741` are shipped. `M21` is optional. `M469` through `M470` are deferred multi-PC distributed `arena-agent` rollout. `M483`, `M490`, `M496`, `M498`, `M499`, `M504`, and `M507` were cut from the original roadmap.

| Tier | Shipped |
| --- | --- |
| `M12` to `M196` | 9-language static-verified harness pipeline, zero-network `bwrap` execution verification, build-system parity, and OSS-Fuzz compliance. |
| `M200` to `M440` | FuzzerLLM Arena v1 through v3: Rust 4-crate engine, obsidian `rust-glass` frosted optics, global Left Rail target scoping, live BYOK model combobox, diagnostics drawer, Python dynamic `bwrap` coverage, and capability-aware Crash Inspector. |
| `M441` to `M465` | Arena v4 Unified Studio folding the Create workflow (`Studio`, `Ranking`, `Workbench`, `OSS-Fuzz`) and `Arena` monitoring into one two-tier safety web app. |
| `M466` to `M741` | Academic and industry SOTA Waves F through AF: MOpt PSO, AFLGo harmonic distance, RedQueen colorization, Nautilus grammar splicer, Syzkaller call-sequence mutator, FairFuzz rare-branch masks, Entropic rare-edge energy, AFL-cmin set-cover, header-preserving ddmin, STADS Chao1 stopping rule, crash exploitability and SLA triage, Introspector blocker scoring, FuzzBench Friedman ranking, SHA-256 corpus SBOM, format profiler, and signed release gate. |
| `M724` to `M741` | Wave AE cross-module 8-engine Rust E2E chain, 10-route Replay HTTP contract tests, zero-duplicate CLI registry gate, and closed-loop Python SOTA dogfood tests. |
| `M728` to `M741` | Wave AF: LAF-Intel CompCov, zero-loss seed pruner, rust-glass bevel optics, and `self-fuzz-parsers`. |

Wave AG (`M736` to `M741`) adds a dynamic target reprioritizer and a multi-language `rank-fuzzability` scorer.

## Safety Invariants

- `--dangerously-execute-created-code` stays a double opt-in gate and is never bypassed.
- Execution runs zero-network under `bwrap`.
- `#![forbid(unsafe_code)]` holds across all 4 Rust crates.
- SQLite analyzers open read-only with `?mode=ro`.