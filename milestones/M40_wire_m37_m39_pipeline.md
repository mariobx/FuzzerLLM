# M40 — Wire M37–M39 Into Multi-Language Pipeline (Local-Model-Built)

## Owner
Dispatch to **Ananke** (`unsloth/ornith`, no-think). Host reviews diff & runs `ruff`/`pytest`.

## Target File
- `src/fuzzer_llm/multilang_pipeline.py`

## Wiring Rules
1. Import:
   - `from fuzzer_llm.ingestion.cpp_context import extract_cpp_header_context`
   - `from fuzzer_llm.ingestion.seed_generator import generate_format_seeds, merge_seeds`
   - `from fuzzer_llm.verification.oracle_auditor import audit_harness_oracles`
2. Inside `run_multilang_target(...)`:
   - When `symbol.language in ("c", "cpp")`, call `extract_cpp_header_context(symbol, src_dir).format_context()` and append to `helper_ctx` if non-empty.
   - Right before `export_bundle(...)`, merge format-aware seeds:
     `gen_seeds = generate_format_seeds(symbol, constraints)`
     `merged_seeds = [SeedInputSpec.model_validate(s) if isinstance(s, dict) else s for s in merge_seeds(best_spec.seed_inputs, gen_seeds)]`
     and include `"seed_inputs": merged_seeds` in `best_spec.model_copy(update=...)`.
   - Call `oracle_audit = audit_harness_oracles(symbol.language, code_text, roundtrip_pair=constraints.roundtrip_pair, target_callable=symbol.qualname)`.
   - Attach `"oracle_audit": oracle_audit.model_dump(mode="json")` inside the `quality_score` dict passed to `export_bundle(...)`.
   - Add `oracle_strength: str = "none"` to `MultilangTargetSummary` and `accepted_entry` in `_persist_run_records(...)`.
