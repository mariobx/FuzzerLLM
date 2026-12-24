# M152: Real OSS Wave F Sweep (`cjson`, `inih`, `json5`, `sqlparse`)

## Goal
Run end-to-end Wave F live proofs on real OSS repos already in `/tmp/fuzzerllm-eval-corpus/`:
1. `cjson` (C) & `inih` (C): generate harnesses, `fuzzerllm verify --minimize-crashes`, and `fuzzerllm evolve --g2fuzz-seeds` in `bwrap`.
2. `json5` (JS): generate harnesses and verify in zero-network `bwrap` via new `node` adapter (`M150`).
3. `sqlparse` (Python): post-Wave-E smoke check + `fuzzerllm compare` against pre-patch baseline.
4. Record exact verified numbers (zero inflation) in `eval_benchmark/results/SCOREBOARD.md`.
