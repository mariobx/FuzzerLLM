# M31 — Oracle Modes, Merged Mined Dict & OSS-Fuzz-Ready Bundle Export

## Scope
1. Add `--oracle-mode [auto|crash-only|roundtrip|differential]` to `fuzzerllm fuzz` and `multilang_pipeline.py`.
2. Wire `constraints.py` + `dict_miner.py` + `quality_scorer.py` directly into `multilang_pipeline.py`:
   - Inject cleanup pairs, round-trip inverse API, and multi-line constructor hints into synthesis & repair prompts.
   - Merge deterministic AST-mined `dict_tokens` with LLM-proposed `dict_tokens` (deduped, capped cleanly).
   - Score every exported harness with `score_harness_quality(...)` and persist `reports/quality_score.json` + `metadata_index.json` + `pipeline_runs.csv`.
3. Upgrade `export/bundle_exporter.py`:
   - Write `reports/quality_score.json` when provided.
   - Write `oss_fuzz/project.yaml` template (non-executing static scaffold with language & sanitizer defaults) and `seeds_manifest.json`.
   - Escape binary/hex tokens safely inside `fuzz.dict`.
