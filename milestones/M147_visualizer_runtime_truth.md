# M147: Visualizer Runtime Truth KPIs, `power_pack/`, `evolution_history` & Crash Validation

## Goal
Surface all Wave A–E runtime truth artifacts inside the RFC-LLM obsidian visualizer (`src/fuzzer_llm/visualizer/` — zero `innerHTML`, zero CDN):
- Overview KPIs pull `/api/smoke-summary` to show **Real `cov-pass` vs Static `GOLD`**, **Total Execs**, **Bug Hits**, and **Blind Count** right beside the static KPIs!
- Target `checks` / `ossfuzz` views display `crash_validation` (confidence pill + minimized PoC size), `evolution_history.json` (generation table + cov delta), and syntax-highlighted `power_pack/*` scaffolds (`mutator.proto`, `mutator.py`, `grammar_automaton.json`, `afl_cmplog.sh`).
