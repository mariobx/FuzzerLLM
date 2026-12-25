# MILESTONES

> [!NOTE]
> This is a pointer file. The full history is archived at `.archive/milestones-v0.3/MILESTONES.md`.

## Current Scope
**M12–M366 (M21 [ ])**

This scope encompasses:
- 9-language static-verified fuzz harness generator.
- Zero-network `bwrap` execution-backed verification & benchmarks.
- **FuzzerLLM Arena**: Rust/Axum + React/TypeScript live fuzzing command center.

## Navigation
- Full Roadmap: [milestones/INDEX.md](milestones/INDEX.md)

## Safety & Constraints
- **CRITICAL**: Never bypass the `--dangerously-execute-created-code` double opt-in gate.
- Keep `fuzzerllm view` strictly separate from the Arena.
- `M21` remains an optional milestone.
