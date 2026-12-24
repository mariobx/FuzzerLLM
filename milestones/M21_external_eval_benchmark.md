# M21 (Optional) — Standalone External Outcome Benchmark (`eval_benchmark/`)

> **Read `milestones/INDEX.md` first.** This milestone is **completely optional** and **strictly isolated** from `src/fuzzer_llm/`. `fuzzerllm` itself MUST NEVER import, invoke, or depend on `eval_benchmark/`.

## 1. Dependencies & Goal
- **Depends on:** `M20` (can be skipped for initial `v1.0.0` release).
- **Goal:** Give the **user** a standalone, reproducible benchmark harness they run **themselves** inside an isolated Docker/VM sandbox to answer one concrete question: *Do `FuzzerLLM`-generated harnesses actually beat naive one-shot LLM prompts and avoid wasted fuzzing cycles?*

## 2. Hard Bans
- **NEVER run `eval_benchmark/run_eval.sh` inside `fuzzerllm`, CI, or on the host outside an isolated container/VM.**
- **NEVER import anything from `eval_benchmark/` inside `src/fuzzer_llm/`.**
- **NEVER measure "similarity to human harnesses"** — measure **real fuzzing outcomes** only!

## 3. Exact Outcomes Measured (`eval_benchmark/score_eval.py`)
For each pinned target repo × condition (`naive_oneshot` vs `fuzzerllm_static_verified`):
1. **Compile / Syntax Pass Rate (`%`):** Fraction of generated bundles that build cleanly inside the isolated language container without human edits.
2. **Branch / Edge Coverage Delta (`%`):** Unique coverage edges hit in a fixed budget (e.g. `5 min` per target) compared against the naive baseline (and optionally against OSS-Fuzz reference target where available).
3. **Known-Bug Recall (`hits / total`):** Number of pinned real historical bugs / known CVEs reproduced inside the fixed budget.
4. **False-Positive Crash Rate (`%`):** Fraction of reported crashes caused by harness defects (null deref from bad setup, unmocked env, invalid arg preconditions) vs. genuine target bugs.
5. **Generation Cost & Tokens per Valid Harness:** Total USD + input/output tokens divided by number of compiling, non-false-positive harnesses.

## 4. Exact Layout
```text
eval_benchmark/
  README.md                  # Explicit sandbox warnings + how to run externally
  targets.yaml               # Small pinned manifest (1-2 tiny repos per lang: Python, C/C++, Rust, Go, JS/TS) with pinned git commits & known bug signatures
  Dockerfile.eval            # Non-root isolated sandbox image template (no network during target runs!)
  run_eval.sh                # User-run script executing baseline vs FuzzerLLM bundles with --network=none, memory/CPU/time caps
  score_eval.py              # Pure-Python scorer reading JSON result logs -> benchmark_report.md + benchmark_results.json
  test_score_eval.py         # Unit test using synthetic JSON fixtures (NO Docker, NO target execution!)
```

## 5. `targets.yaml` Schema
```yaml
targets:
  - id: example_c_parser
    language: c
    repo_url: "https://github.com/<owner>/<repo>.git"
    commit: "<40-char-sha>"
    target_callable: "<symbol>"
    known_bug_signature: "<asan/ubsan/exception regex>"
    budget_seconds: 300
    notes: "Pinned minimal CVE/OSS-Fuzz target."
```

## 6. Verification Gate (Host-Safe, Zero Execution)
```bash
.venv/bin/ruff check eval_benchmark/score_eval.py eval_benchmark/test_score_eval.py
.venv/bin/pytest eval_benchmark/test_score_eval.py -q
! grep -rn "eval_benchmark" src/fuzzer_llm/
```
