# Wave 3: Workbench Repair Diffs, OSS-Fuzz Export, and Closed Loop Handoff (M454 to M459)

Status: Planned (not started).

## Milestones

- [x] M454: Implement `WorkbenchView.tsx` showing the selected target's generated harness code, call graph/context summary, structured compiler or validator error diagnostics, and side by side repair attempt diffs across iterations.
- [x] M455: Add interactive Re-run and Repair controls inside `WorkbenchView.tsx` so users can swap providers or models via the live model combobox, edit custom guidance notes, trigger a fresh repair pass, and compare the resulting harness diff.
- [x] M456: Wire the one click Send to Arena action from `WorkbenchView.tsx` and `StudioView.tsx`, enqueueing validated harnesses (plus optional seed corpus and dictionary) into Arena's queue and optionally switching directly to `Arena` mode on the same target.
- [x] M457: Implement `OssFuzzView.tsx` with tabs for generated `Dockerfile`, `build.sh`, `project.yaml`, harness files, OSS-Fuzz compliance check results, and a verified archive download endpoint.
- [x] M458: Add the closed loop Improve Harness button in Arena's `CoverageView.tsx` and `OverviewView.tsx` that jumps to `Create` -> `Workbench` for the active target with its top uncovered coverage blockers and branch hints pre-loaded.
- [x] M459: Implement the Load Past Run Folder modal in `Create` mode (matching Arena's campaign history pattern) so any prior `fuzzerllm fuzz` or `rank` output directory on disk can be inspected, repaired, or sent to Arena.
