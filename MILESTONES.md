# MILESTONES

> [!NOTE]
> This is a pointer file. The full history is archived at `.archive/milestones-v0.3/MILESTONES.md`.

## Current Scope
**M12-M406 (M21 [ ])**

This scope encompasses:
- 9-language static-verified fuzz harness generator.
- Zero-network `bwrap` execution-backed verification & benchmarks.
- **FuzzerLLM Arena v2**: Rust/Axum + React 19 (Radix UI + Liqui Glass) fuzzing workbench with SQLite Target Queue, 4-engine Seed Synthesis, and BYOK provider management.

## Navigation
- Full Roadmap: [milestones/INDEX.md](milestones/INDEX.md)

## Safety & Constraints
- **CRITICAL**: Never bypass the `--dangerously-execute-created-code` double opt-in gate.
- Keep `fuzzerllm view` strictly separate from the Arena.
- `M21` remains an optional milestone.
