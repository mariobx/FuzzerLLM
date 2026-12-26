# Arena v4 Unified Studio Master Plan (M441 to M465)

Status: Planned. Do not implement code until Arena v3 (M407 to M440) and Wave 6 Murmur dogfooding are shipped and Mario gives the green light.

## Goal

Fold the legacy Python pipeline visualizer (`src/fuzzer_llm/visualizer/`) into the Rust `fuzzerllm-arena` web application so FuzzerLLM has one unified web studio for both fuzz target generation and live fuzzing execution.

## Settled Design Decisions

1. Dual mode header switcher (`Create` and `Arena`) in `TopHeader.tsx` sharing one persistent Left Rail. The rail shows linked targets with mode aware badges and keeps `ALL` pinned at the top. Toggling between `Create` and `Arena` preserves the currently selected target, and every built or validated harness offers a direct Send to Arena action.
2. Full Interactive Studio in the browser. Users can both watch CLI runs in real time and launch new `rank` or `fuzz` generation jobs directly from the browser using Arena's existing BYOK provider store and live Murmur model picker, with an optional auto enqueue switch that hands finished targets straight to Arena.
3. Rust `fuzzerllm-arena` becomes the single HTTP and WebSocket web server. `fuzzerllm studio` is the new primary CLI launcher, `fuzzerllm fuzz --visualize` opens the unified server in `Create` mode, and the UI adds a Load Past Run Folder picker. The legacy `aiohttp` HTML visualizer stays untouched until 100% feature parity is verified, then gets deprecated cleanly.
4. Deep live generation telemetry streams over WebSocket: per target pipeline stage pills (Scan, Rank, CKG, Context, Synth, Validate, Repair, Done), live LLM token and cost meter, streaming harness source code, compiler or validator error diffs across repair attempts, and auto enqueue state.
5. Two tier safety boundary. `Create` mode runs without `--dangerously-execute-created-code` so users can rank, inspect call graphs, synthesize harnesses, and export OSS-Fuzz bundles safely. Live `bwrap` execution, Auto Fuzz, and Crash Replay stay locked behind a clear safety banner unless the server was launched with `--dangerously-execute-created-code`.
6. Four focused tabs inside `Create` mode: Studio (live run stream, job launcher, token/cost telemetry, stage DAG), Ranking (filterable candidate list, complexity/sink scores, selection checkboxes to generate harnesses), Workbench (per target harness editor, repair diff history, model re-run/repair picker, Send to Arena), and OSS-Fuzz (generated Dockerfile, build.sh, project.yaml preview, compliance checks, zip export).
7. Closed loop round trip between `Create` and `Arena`. Users pick functions in Ranking, re-run or repair any harness with another model in Workbench, push targets to Arena, and jump back from Arena Coverage or Overview via an Improve Harness action that pre-fills uncovered blockers and branch hints in `Create`.

## Wave Summary

* Wave 1 (M441 to M447): Rust Studio backend, Python bridge event stream, two tier safety enforcement, and OpenAPI schema.
* Wave 2 (M448 to M453): Unified `Create` and `Arena` shell, shared mode aware Left Rail, and Studio + Ranking views.
* Wave 3 (M454 to M459): Workbench repair diffs, OSS-Fuzz bundle preview/export, closed loop Improve Harness handoff, and Load Past Run Folder.
* Wave 4 (M460 to M465): CLI entrypoints (`fuzzerllm studio` and `fuzzerllm fuzz --visualize`), parity audit against legacy visualizer, headless visual verification, deprecation gate, and full release test suite.
