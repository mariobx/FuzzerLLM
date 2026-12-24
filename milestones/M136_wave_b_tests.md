# M136: Wave B Comprehensive Tests (`tests/test_m131_m135.py`)

## Goal
Create `tests/test_m131_m135.py` testing every Wave B module:
- `target_intel.py`: grammar terminal extraction, `bnf_preview` cap, `dict_lines`, `bypass_hints` (magic bytes, length gate), `prompt_block` cap.
- `sequence_context.py`: `build_sequence_index` filters `< 2`-method containers, `sequence_hint_for_symbol` formats `init -> mutate -> query -> cleanup` cleanly and returns `""` for stateless functions.
- `directed_runner.py`: builds edges from `callee_names`, resolves unambiguous target IDs, writes `distance.cfg.txt` and `libafl_targets.json` with valid JSON/distances.
- `power_pack.py`: emits `manifest.json`, `afl_cmplog.sh` for C/C++, `Cargo.libafl.toml` for Rust/C++, `grammar_automaton.json` when grammar extracted.
- `smoke_repair.py`: loop exits immediately on `passed_with_cov`, retries on `passed_blind`/`dict_error`/`NameError`, stops when `repair_fn` returns `False`, sets `improved=True` when coverage rises or bucket improves.
- Pipeline integration check: verify `multilang_pipeline.py` calls `collect_target_intel`, `sequence_hint_for_symbol`, `export_directed_artifacts`, and `export_power_pack`.
