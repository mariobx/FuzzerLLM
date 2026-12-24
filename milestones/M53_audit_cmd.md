# M53 — `fuzzerllm audit <run_dir>` Offline CLI Subcommand

## Target File
`src/fuzzer_llm/cli/audit_cmd.py`

## Requirements
1. `audit_command(run_dir: Path = typer.Argument(...), export_sarif: Path | None = typer.Option(None, "--export-sarif"), fail_on_error: bool = typer.Option(False, "--fail-on-error")) -> None`:
   - Scan `run_dir` (`metadata_index.json`, `*/reports/static_checks.json`, `*/reports/quality_score.json`, and primary harness files).
   - Reuse `fuzzer_llm.verification.false_crash_guard.check_false_crash_risks` and `fuzzer_llm.export.sarif_exporter.collect_audit_sarif_items` / `write_sarif_report`.
   - Print concise summary: target count, tier counts, avg quality score, high false-crash risk count, and per-target line with status/score/risks.
   - If `export_sarif` is set, write SARIF 2.1.0 report there.
   - If `fail_on_error` is True and any target has `error_count > 0` or high false-crash risk, `raise typer.Exit(code=1)`.
   - Exit 2 if `run_dir` does not exist.
