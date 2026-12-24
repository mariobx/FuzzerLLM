# M22 — End-to-End Multi-Language Pipeline & Local-LLM Hardening Loop

> Depends on archived `M12`–`M20`. Turns `fuzzerllm fuzz` into a true end-to-end multi-language generator across all 7 languages (`python`, `c`, `cpp`, `rust`, `go`, `js`, `ts`) and iteratively hardens prompts, KB, validators, CKG/ranker, and repair loop against real local LLMs on real OSS parser repositories.

## Goals
1. Wire `fuzzerllm fuzz` directly through `ingestion/` → `ir/` → `backends/` → `kb_loader` → `verification/static_engine.py` → `export/bundle_exporter.py` via `src/fuzzer_llm/multilang_pipeline.py` (preserving existing unit tests).
2. Add direct backend-prefixed local routing (`unsloth/`, `llama-server/`, `strata/`, `nyx/`, `ollama/`, `kimi/` host-only) in `system_config.py`.
3. Fix real-world OSS ranking flaws discovered in Round 0 (`static` C helpers outranking public API, `example/` singular dir, `docs/` dir, C++ template qualifiers).
4. Benchmark `fuzzerllm fuzz` across 10 cloned OSS parser repos (`/tmp/fuzzerllm-eval-corpus/`, never committed) + expanded harder fixtures in `tests/fixtures/multilang/`, testing multiple local model tiers and updating `SCOREBOARD.md` after every round.
5. Respect all hard bans: zero target/harness execution in `src/fuzzer_llm/`, no `ROI`, no SFT/DPO/RLVR, no runtime network fetches, never touch `main` or `Local-AI-Dash`.
