# M45 — Unit Tests for M41–M44 (SARIF Loader, Blocker Analyzer, Sink Scanner, SARIF Exporter)

## Target File
`tests/test_m41_m44.py`

## Requirements
Write crisp, real pytest tests (zero stubs, zero `pass`, zero `assert True`, ruff-clean, `from __future__ import annotations`):
1. `sarif_loader`: parse valid SARIF 2.1.0 JSON (`file://./src/a.c`, `error`/`warning`/`note`), handle missing/malformed file returning `[]`, and verify `compute_sarif_boost` caps boost at `40.0` and checks line range.
2. `blocker_analyzer`: detect `magic_check`, `checksum`, `length_gate`, `state_precondition`, `callback_or_thread`; verify `difficulty` (`low`/`medium`/`high`) and `format_prompt_block()` returns `""` when empty.
3. `sink_scanner`: detect C (`memcpy`/`system`), Rust (`unsafe`/`.unwrap()`), Python (`pickle.loads`/`eval(`), Go (`unsafe.Pointer`), JS (`new RegExp(`); verify `summarize_sinks` counts match.
4. `sarif_exporter`: verify `build_sarif_document` emits SARIF `2.1.0` schema and dedupes `rules[]`; verify `write_sarif_report` writes valid JSON; verify `collect_audit_sarif_items` collects issues/findings from `tmp_path/*/reports/*.json`.
