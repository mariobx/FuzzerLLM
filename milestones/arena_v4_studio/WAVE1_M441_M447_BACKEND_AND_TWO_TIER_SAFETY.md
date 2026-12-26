# Wave 1: Studio Backend, Event Stream, and Two Tier Safety (M441 to M447)

Status: Planned (not started).

## Milestones

- [x] M441: Extend `arena-core` protocol types with `StudioMode`, `StudioJobSpec`, `PipelineStageEvent`, `RepairAttemptDiff`, `LlmUsageTotals`, and `RankingCandidate` structs (preserving `#![forbid(unsafe_code)]`).
- [x] M442: Add two tier execution guard in `arena-server` so `fuzzerllm-arena --studio` (or `--mode create`) starts cleanly without `--dangerously-execute-created-code`, while hard locking `/api/v1/campaign/start`, `/api/v1/workers/*`, `/api/v1/crashes/*/replay`, `/api/v1/crashes/*/minimize`, and live `bwrap` execution with HTTP 403 unless the flag is present.
- [x] M443: Build `studio_routes.rs` in `arena-server` with REST endpoints for launching `rank` and `fuzz` jobs (`POST /api/v1/studio/jobs`), cancelling active jobs, listing past run folders (`GET /api/v1/studio/runs`), loading a past run folder into Studio state (`POST /api/v1/studio/runs/load`), and sending validated harnesses into the Arena queue (`POST /api/v1/studio/handoff`).
- [x] M444: Add JSONL streaming bridge commands in `src/fuzzer_llm/cli/arena_bridge.py` (`studio-rank`, `studio-fuzz`, `studio-repair`, `studio-load-run`) that reuse Arena's BYOK provider configs and live Murmur gateway URL, emitting real time stage transitions, token/cost counts, harness code, and repair diffs over stdout without leaking secrets.
- [x] M445: Wire `studio_runner` in `arena-runner` to supervise Python studio jobs with `kill_on_drop`, path containment checks, secret env redaction, and WebSocket broadcast into `/ws` so browser clients receive sub second generation updates.
- [x] M446: Support `POST /api/v1/studio/improve-from-arena` to pull active target coverage blockers, uncovered branch lines, and corpus stats from `AppState` and seed a pre-filled repair or re-generation job payload.
- [x] M447: Update `arena/openapi.yaml` and add Rust + Python unit tests covering two tier safety refusals, JSONL event parsing, and path traversal rejection.
