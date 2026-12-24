# M55 — Unit Tests for M51–M54 (Reachability, Repro Packager, Audit CLI, Diff CLI)

## Target File
`tests/test_m51_m54.py`

## Requirements
Write crisp, real pytest tests (zero stubs, zero `pass`, zero `assert True`, ruff-clean, `from __future__ import annotations`):
1. `reachability`: build a 4-node `SimpleNamespace(symbols=..., call_edges=...)` graph including a cycle; assert `reachable_count`, `max_depth`, `branch_density > 0`, and `unreached_siblings`.
2. `repro_packager`: test `write_bundle_checksums`, `verify_bundle_checksums` (both valid and tampered file detecting mismatch), and `write_reproduce_guide`.
3. `audit_cmd`: invoke `audit_command` via a tiny Typer app + `CliRunner` on a `tmp_path` run directory with `metadata_index.json`, `reports/static_checks.json`, `reports/quality_score.json`, and a C harness; test `--export-sarif`, `--fail-on-error` returning exit code 1 on error/high risk, and missing dir returning exit code 2.
4. `diff_cmd`: test `diff_runs` (`improved`/`regressed`/`unchanged`/`added`/`removed`), `format_diff_markdown`, and `diff_command --json` via `CliRunner`.
