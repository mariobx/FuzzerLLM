# MILESTONES

> [!NOTE]
> This is a pointer file. The archived history is at `.archive/milestones-v0.3/MILESTONES.md`.

## Shipped Scope
**M12 through M440 (M21 optional)**

This scope covers:
- 9-language static-verified harness pipeline.
- Zero-network `bwrap` execution-backed verification.
- **FuzzerLLM Arena v3**:
  - Obsidian `rust-glass` frosted optics.
  - Global Left Rail target scoping across all tabs.
  - Live provider model combobox for local Murmur and BYOK endpoints.
  - Structured Diagnostics and Action Logs drawer.
  - Real Python dynamic `bwrap` coverage.
  - Capability-aware Crash Forensic Inspector.
  - Live dogfooding against Murmur and self-fuzzing of FuzzerLLM.

## Planned Next Scopes
Reviewed and queued, not yet started.

- **M441 through M465**: Arena v4 Unified Studio (`milestones/arena_v4_studio/ARENA_V4_STUDIO_MASTER_PLAN.md`). Folds the legacy HTML pipeline visualizer into a unified `Create` and `Arena` web app with two-tier safety.
- **M466 through M515**: Academic SOTA Roadmap (`milestones/sota_v5_research/SOTA_V5_MASTER_PLAN.md`). Covers:
  - P0 Arena engine and agent correctness.
  - LSP-backed CKG and HarnessAgent multi-agent synthesis.
  - Real Z3 SMT and evolutionary G2FUZZ generators.
  - Closed-loop BandFuzz and FOX scheduling.
  - AutoCodeRover crash-to-patch remediation.
  - Branch-level polyglot coverage.

## Navigation
- Full Roadmap: [milestones/INDEX.md](milestones/INDEX.md)

## Safety & Constraints
- Never bypass the `--dangerously-execute-created-code` double opt-in gate.
- Keep `fuzzerllm view` strictly separate from the Arena until Arena v4 parity is verified.
- Keep `#![forbid(unsafe_code)]` across all Rust crates.
- `M21` remains an optional milestone.