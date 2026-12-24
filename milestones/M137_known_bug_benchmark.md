# M137: Standalone Known-Bug Benchmark (`eval_benchmark/`)

## Goal
Build a **reproducible, self-contained, standalone** benchmark under `eval_benchmark/` (NOT imported by `src/fuzzer_llm/`) that measures FuzzerLLM's **real bug-finding & coverage power** across models (`deepseek/deepseek-v4.1-flash-1214:tee`, `claude-haiku-5.5`, local `cascade`, etc.):
1. `eval_benchmark/targets/buggy_parsers.py` — 5 realistic, clean mini-parsers/state-machines with **real planted bugs** (no toy `assert False`!):
   - `parse_tlv_packet(data: bytes)` — hidden `IndexError` on truncated length prefix after magic header `b"TLV\x01"`
   - `decode_rle(data: bytes)` — hidden `ValueError` / infinite-expansion memory guard bug on `0xFF` run byte
   - `eval_mini_expr(expr: str)` — hidden `ZeroDivisionError` / `RecursionError` on deeply nested parens or modulo-by-zero
   - `parse_ini_section(text: str)` — hidden `KeyError` / `ValueError` on malformed `[` bracket or escaped newline
   - `SessionBuffer` — stateful `open` / `write` / `seek` / `read` / `close` class with hidden state-corruption `AssertionError` / `IndexError` when `seek` precedes `write` after `close`
2. `eval_benchmark/run_bench.py` — invokes `fuzzerllm fuzz` against `eval_benchmark/targets/` for each model, runs `fuzzerllm verify --dangerously-execute-created-code --sandbox bwrap --src-dir eval_benchmark/targets --seconds 5`, computes **runtime pass rate, blind rate, `NameError`/dict defect rate, total/avg coverage edges, bugs caught (`crash_candidate` / `oracle_failure` / `runtime_error` / `timeout`), elapsed time, and accurate USD cost**, and emits `eval_benchmark/results/summary.json` + Markdown scoreboard!
3. Never imports `fuzzer_llm` inside `targets/`; runs `verify` strictly inside `bwrap`.
