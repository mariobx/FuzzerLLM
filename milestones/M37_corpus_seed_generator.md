# M37 — Format-Aware Corpus Seed Generator (0-Token, Local-Model-Built)

## Owner
Dispatch to **Ananke** (`unsloth/qwen4`, no-think or `coi` worker). Host does NOT write implementation code.

## Target File
- **ONLY** `src/fuzzer_llm/ingestion/seed_generator.py`

## Requirements
1. `generate_format_seeds(symbol: Any, constraints: Any = None, *, max_seeds: int = 8) -> list[dict[str, str | None]]`:
   - Detect target format heuristically from `symbol.name`, `symbol.file_path`, `symbol.source_code`, and `symbol.language` (`json`, `ini`, `toml`, `semver`, `http`, `uri`, `env`, `generic`).
   - Return deterministic, diverse edge-case seed dicts matching `SeedInputSpec` (`{"name": ..., "content_utf8": ..., "content_hex": None}` or hex for binary edge cases): empty, minimal valid, nested/boundary, malformed/truncated, escape/unicode, large-repeat trigger (<=512 bytes).
   - Zero network, zero target execution, zero external deps.
2. `merge_seeds(llm_seeds: list[Any], generated_seeds: list[dict[str, Any]], *, max_total: int = 12) -> list[Any]`:
   - Deduplicate by `(content_utf8, content_hex)` preserving order, keeping LLM seeds first and filling up to `max_total` with format-aware seeds.
3. All code must be ruff-clean, typed (`from __future__ import annotations`), module docstring on line 1, under 180 lines.
