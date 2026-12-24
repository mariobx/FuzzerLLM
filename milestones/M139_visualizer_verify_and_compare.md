# M139: Surface Runtime Smoke Metrics, `power_pack/`, & `directed/` in Visualizer

## Goal
Update `src/fuzzer_llm/visualizer/server.py` and `src/fuzzer_llm/visualizer/static/` (code-first RFC-LLM obsidian theme, zero `innerHTML`, zero CDN) so every target shows:
- `smoke_verify` (`reports/smoke_verify.json`): status chip (`cov-pass`, `blind`, `dict-err`, `name-err`, `oracle-fail`, `crash!`), `execs`, `exec_per_sec`, `cov_edges`, `sandbox_tier`, `error_summary`.
- `power_pack`: list & syntax-highlighted previews of emitted `power_pack/*` scaffolds (`manifest.json`, `grammar_automaton.json`, `mutator.proto`, `mutator.py`, `afl_cmplog.sh`).
- `/api/smoke-summary`: returns `smoke_summary.json` for Overview KPI cards (real runtime pass rate vs static `GOLD` rate!).
