# Wave 4: Unified CLI, Parity Audit, Visual Gate, and Legacy Deprecation (M460 to M465)

Status: Planned (not started).

## Milestones

- [ ] M460: Add the `fuzzerllm studio` CLI subcommand in `src/fuzzer_llm/cli/` launching `fuzzerllm-arena` in unified Studio mode (opening the browser automatically unless `--no-open` is passed), with optional `--dangerously-execute-created-code` to enable live fuzzing in the same session.
- [ ] M461: Update `fuzzerllm fuzz --visualize` and `fuzzerllm rank --visualize` to open `fuzzerllm-arena` directly in `Create` mode streaming the active CLI run, while preserving a `--legacy-visualizer` fallback flag during the transition window.
- [ ] M462: Complete a feature parity checklist verifying every panel, metric, graph, and artifact previously exposed in `src/fuzzer_llm/visualizer/` works cleanly inside Unified Studio (`Create` mode) with zero regressions.
- [ ] M463: Extend `scripts/capture_arena_screenshots.mjs` to capture and visually verify all 4 `Create` tabs, mode toggle target persistence, two tier safety lock banner, Workbench repair diff, and OSS-Fuzz preview at 1440x900 with zero console errors or horizontal overflow.
- [ ] M464: Run 4 parallel read only audits (Rust safety, Python bridge and path containment, SPA contract and anti slop, CLI and security boundary) and fix every P0/P1 finding before deprecation.
- [ ] M465: Emit deprecation notice on legacy `aiohttp` visualizer entrypoints once parity passes 100%, update `README.md`, `ARCHITECTURE.md`, and `MILESTONES.md`, and pass the full Cargo + Ruff + TypeScript + Pytest release gate.
