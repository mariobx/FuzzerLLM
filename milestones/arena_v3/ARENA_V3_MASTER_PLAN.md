# FuzzerLLM Arena v3 Master Plan (`M407` to `M440`)

## Goal

Upgrade FuzzerLLM Arena v2 into a crisp, high contrast dark Liquid Glass workbench modeled optically on `MasterKPG/rust-glass`, with a single global `ALL` + per target Left Workspace Rail controlling every tab, a searchable live `/v1/models` picker for `LLM G2FUZZ`, automatic bounded `bwrap` line coverage, structured agent readable diagnostics logging, Local Host registration in Nodes, live Target vs Target comparison in Compare, a full stack action reliability and security hardening sweep, and real world read only dogfooding against `Local-AI-Dash` (Murmur) writing verified crash reports into `~/Downloads/murmur-fuzz-reports/`.

## Locked Design Decisions (From `/grill-me`)

1. Single dark glass visual system inspired by `MasterKPG/rust-glass` (`Material::REGULAR` and `Material::THICK` optical curves): deep obsidian canvas (`#040406`) with subtle dark crimson geometric ribbons behind frosted cards (`backdrop-filter: blur(26px) saturate(175%)`), crisp `1px` diagonal specular glass rims, dark outer hairline edges, muted crimson accent (`#e11d48`), calmer desaturated chart colors, and compact smoked glass hover tooltips (`max-width: 230px`). Remove `Solid OLED` surface toggle and remove broken `OLED White` accent preset; keep `Crimson` (default), `Steel Blue`, and `Warm Amber`.
2. Left Workspace Rail is the single global scope everywhere with `ALL` pinned sticky at the top. Remove duplicate per tab target dropdowns in Coverage, Corpus, and Seed Synthesis. Clicking a target filters Overview KPIs, all 4 live time series charts, Active Workers, Queue highlight, Coverage source viewer, Crashes, Corpus, and Seed Synthesis. Clicking `ALL` shows unified All Targets views across Overview, Coverage (target coverage matrix + cross target blockers), Corpus (unified seed table tagged by target), Crashes, and Queue.
3. Searchable Provider + Model combobox in Seed Synthesis powered by live `GET /api/v1/providers/{id}/models` (auto discovering Murmur gateway and BYOK models, with search filter + manual override fallback), paired with structured JSONL diagnostics (`arena_diagnostics.jsonl` + `GET /api/v1/diagnostics/events` + `POST /api/v1/diagnostics/client-error`) readable by both users and coding agents.
4. Automatic bounded zero network `bwrap` coverage collection (Python `sys.settrace` line hit runner + C/C++/Rust `llvm-cov` when available, with honest fallback to live libFuzzer edges + static reachability), Local Host auto registration in `Nodes`, live Target vs Target + Campaign vs Campaign diffing in `Compare`, and plain English labels for jargon such as `UCB1` (`Smart Auto-Focus (UCB1)`).
5. Full stack Action Reliability and Security Hardening wave auditing every UI action, Rust route, `bwrap` mount, secret boundary, and subprocess wrapper, signed off with headless Brave `1440x900` visual and interactive verification.

## Orchestration Rules

- All repository code, test, UI, and doc edits are delegated through `local-coder` across live local GPUs (Ananke `Ornith-1.5-35B-A3B` and NYX `NYX/gemma-4-12B-agentic-v2` via Murmur) alongside Nous (`deepseek-v4.1-flash-1214`, `claude-haiku-5.5`).
- Hard invariants remain unchanged: `src/fuzzer_llm/visualizer/` untouched, `--dangerously-execute-created-code` double opt in enforced, zero network `bwrap`, `#![forbid(unsafe_code)]`, zero `dangerouslySetInnerHTML`, zero external CDNs, and zero raw API key leaks.

## Wave Index

- [Wave 1 (`M407`-`M412`): Diagnostics, Reliability, Coverage & Live Model APIs](WAVE1_M407_M412_BACKEND_DIAGNOSTICS_COVERAGE_AND_MODELS.md)
- [Wave 2 (`M413`-`M418`): `rust-glass` Optical Port, Contrast & Global Rail Shell](WAVE2_M413_M418_RUST_GLASS_OPTICS_AND_SHELL.md)
- [Wave 3 (`M419`-`M426`): Global Scope Views, Searchable Model Picker & Plain English Clarity](WAVE3_M419_M426_VIEWS_GLOBAL_SCOPE_AND_MODELS.md)
- [Wave 4 (`M427`-`M431`): End-to-End Action Tests & Security Hardening Audit](WAVE4_M427_M431_ACTION_TESTS_AND_SECURITY_AUDIT.md)
- [Wave 5 (`M432`-`M436`): Headless Brave Visual/Interactive Sign-Off & Live Release](WAVE5_M432_M436_VISUAL_AUDIT_AND_RELEASE.md)
- [Wave 6 (`M437`-`M440`): Real-World Dogfooding on Murmur (`Local-AI-Dash`) & External Crash Reports](WAVE6_M437_M440_MURMUR_DOGFOOD_AND_CRASH_REPORTS.md)
