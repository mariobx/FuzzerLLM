# M120a — Python Project Structure & Code-Quality Cleanup (Pre-Triage)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers first, then host triage & final verification
- **Goal:** Before final triage/capstone closeout, research modern Python `src/`-layout best practices (PEP 621 / Hatchling / Ruff / strict module boundaries / zero duplicate legacy packages) and have local `coi` workers reorganize and clean up `src/fuzzer_llm/`.

## Planned Cleanup Checklist (Audit Against Live Tree Before Dispatching Workers)
1. **Eliminate duplicate / confusing legacy package pairs** in `src/fuzzer_llm/`:
   - Compare `ir/` vs `intermediate_representation/`
   - Compare `ingestion/` vs `target_ingestion/`
   - Compare `verification/` vs `verification_engine/`
   - Compare `export/` vs `code_generation/`
   - Consolidate or clearly isolate under a single `legacy/` namespace (or migrate callers to canonical modules) with clean deprecation shims ONLY where tests require backwards compatibility.
2. **Enforce clean module boundaries & `__all__` exports** in every subpackage `__init__.py`.
3. **Break up oversized monolithic files** (e.g. `multilang_pipeline.py` ~970 lines, `ckg_builder.py` ~540+ lines) into focused, readable submodules (pure-Python extractors, prompt builders, stage runners).
4. **Tighten `ruff` rules** (imports, unused vars, dead code, type annotations, docstrings on public APIs) and fix all warnings via local workers.
5. **Re-run full verification gate** after cleanup: `ruff check src tests`, `pytest --cov=fuzzer_llm`, `node --check`, `fuzzerllm doctor`, wheel build check, grep audits.

## DO NOT
- Do NOT delete active functionality or break CLI/visualizer entrypoints.
- Do NOT skip local `coi` workers — workers perform the refactors, host triages and verifies afterward.
