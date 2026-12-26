# Wave 2: Unified Shell, Mode Aware Left Rail, Studio and Ranking Views (M448 to M453)

Status: Planned (not started).

## Milestones

- [ ] M448: Add the `Create` and `Arena` mode switcher in `TopHeader.tsx` using the obsidian frosted glass surface (`rust-glass` optics) and swap the primary tab strip cleanly between the 4 `Create` tabs (`Studio`, `Ranking`, `Workbench`, `OSS-Fuzz`) and the 8 `Arena` tabs.
- [ ] M449: Upgrade `WorkspaceRail.tsx` into one unified linked target rail shared by both modes, keeping `ALL` pinned at the top, rendering mode aware badges (pipeline stage pill in `Create` mode, live exec/s + edge/crash counters in `Arena` mode), and preserving `selectedTargetId` across mode switches.
- [ ] M450: Add a non intrusive two tier safety banner in `Arena` mode when the server is running without `--dangerously-execute-created-code`, explaining why live `bwrap` execution and crash replay are locked and showing the exact CLI flag to unlock execution.
- [ ] M451: Implement `StudioView.tsx` with the interactive job launcher (source folder selector, language filter, BYOK provider + searchable Murmur live model combobox, budget/repair limits, auto enqueue toggle), live stage progress pipeline, and live LLM token/cost telemetry strip.
- [ ] M452: Implement `RankingView.tsx` displaying ranked functions with risk scores, sink matches, reachability indicators, search/language filters, multi select checkboxes, and a direct Generate Harnesses button that queues selected symbols into `Studio`.
- [ ] M453: Add frontend TypeScript API client methods (`studioApi.ts`) and verify 3-way OpenAPI + Rust + SPA contract parity with zero TypeScript errors and zero `dangerouslySetInnerHTML`.
