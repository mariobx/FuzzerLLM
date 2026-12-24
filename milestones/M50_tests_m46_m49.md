# M50 — Unit Tests for M46–M49 (Corpus Deduper, CI Templates, LibAFL Scaffold, False-Crash Guard)

## Target File
`tests/test_m46_m49.py`

## Requirements
Write crisp, real pytest tests (zero stubs, zero `pass`, zero `assert True`, ruff-clean, `from __future__ import annotations`):
1. `corpus_deduper`: test exact SHA-256 dedupe, near-duplicate 3-byte shingle Jaccard filtering, `max_seeds` and `max_bytes` caps, and `corpus_stats`.
2. `ci_templates`: test `render_github_clusterfuzzlite_yml` (`c++` mapping, `go` address-only), `render_gitlab_ci_fuzz_yml`, and `write_ci_pack` writing both files in `tmp_path`.
3. `libafl_scaffold`: test `render_afl_cmplog_sh`, `render_libafl_cargo_toml`, and `render_harness_manifest` (`execution_mode == "static_only"`).
4. `false_crash_guard`: test C (`unchecked_alloc`, `uninitialized_struct`, `direct_data_index`, `raw_const_char_cast`), Rust (`unwrap_on_input`), Python (`broad_except`), Go (`ignored_error`), JS (`empty_catch`), and `is_low_false_crash_risk`.
