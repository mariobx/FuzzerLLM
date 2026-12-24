# M54 — `fuzzerllm diff <run_a> <run_b>` Run Comparator CLI Subcommand

## Target File
`src/fuzzer_llm/cli/diff_cmd.py`

## Requirements
1. `diff_runs(run_a: Path, run_b: Path) -> dict[str, Any]`:
   - Load `metadata_index.json` from both run dirs (gracefully handle missing files).
   - Match targets by `target_id`.
   - Compute per-target delta: `tier_a`, `tier_b`, `score_a`, `score_b`, `score_delta` (`round(b-a, 1)`), `status` (`improved`/`regressed`/`unchanged`/`added`/`removed`).
   - Return `{"summary": {"improved": ..., "regressed": ..., "unchanged": ..., "added": ..., "removed": ...}, "targets": [...]}`.
2. `format_diff_markdown(diff_data: dict[str, Any]) -> str`:
   - Render compact Markdown table comparing the two runs.
3. `diff_command(run_a: Path = typer.Argument(...), run_b: Path = typer.Argument(...), json_out: bool = typer.Option(False, "--json")) -> None`:
   - Print Markdown table (or JSON when `--json` passed). Exit 2 if either directory is missing.
