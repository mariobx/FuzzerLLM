# M58 — Tests for M56 HTML Report, M56b OSS-Fuzz Compliance & M57 CLI Wiring

## Target File
`tests/test_m56_m57.py`

## Requirements
Write crisp, real pytest tests (zero stubs, zero `pass`, zero `assert True`, ruff-clean, `from __future__ import annotations`):
Exact import paths:
- `from fuzzer_llm.export.html_report import render_html_report, write_html_report`
- `from fuzzer_llm.export.oss_fuzz_pack import render_dockerfile, render_oss_fuzz_build_sh, render_project_yaml`
- `from fuzzer_llm.verification.oss_fuzz_compliance import validate_oss_fuzz_bundle`
- `from fuzzer_llm.cli.app import app`

Tests:
1. `test_html_report_escapes_xss_and_has_no_cdn`: create `tmp_path/metadata_index.json` with a malicious `<script>alert(1)</script>` target_id, write `reports/quality_score.json` & `reports/static_checks.json`, assert `<script>alert(1)</script>` is NOT in rendered HTML, `&lt;script&gt;` IS present, and `http://`/`https://` CDN links are absent. Also verify `write_html_report`.
2. `test_oss_fuzz_pack_passes_compliance_validator`: generate `oss_fuzz/project.yaml`, `oss_fuzz/Dockerfile`, `oss_fuzz/build.sh` plus primary harness for `c`, `cpp`, `python`, `rust`, `go`, `js`, assert `validate_oss_fuzz_bundle(...).compliant is True` for all 6 languages! Also assert a `build.sh` containing hardcoded `-fsanitize=address` fails compliance (`compliant is False`).
3. `test_cli_registers_audit_and_diff`: run `CliRunner().invoke(app, ["--help"])` and assert both `audit` and `diff` appear, and `fuzz --help` lists `--sarif`, `--export-sarif`, `--html-report`, `--ci-pack`.
