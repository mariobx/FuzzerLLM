# FuzzerLLM Package Architecture

Canonical package layout for `src/fuzzer_llm/`. The v1 packages are retained only
for compatibility with existing Python-only tests; new code targets the canonical
packages below.

## Canonical packages

| Package | Purpose |
|---------|---------|
| `ir/` | Declarative harness spec (targets, fuzzing strategy, inputs). |
| `ingestion/` | Parse/transform source into a machine-agnostic IR (`ckg_models.py` breaks the 3-way lazy import cycle with `kotlin_ckg.py` and `swift_ckg.py`). |
| `backends/` | Language-specific fuzz harness generation (9 languages: Python, C, C++, Rust, Go, JS, TS, Kotlin, Swift). |
| `verification/` | Static checks and anti-cheat validation. |
| `export/` | Harness/spec emission and packaging. |
| `cli/` | Command-line entry points (`doctor_cmd.py` imports `PYTHON_VALID_FDP_METHODS` from `backends/python/validator.py`). |
| `kb/` | Knowledge base / reusable rules (`_bm25.py` provides the shared pure-Python BM25 core). |
| `visualizer/` | Pipeline output visualization. |

## Top-level runtime modules

- `multilang_pipeline.py` — canonical multi-language fuzz pipeline and harness synthesis orchestration.
- `pipeline_helpers.py` — shared pipeline helper utilities.
- `pipeline_reporting.py` — pipeline result reporting (owns `update_run_metadata_index`, re-exported by `verification_engine/trajectory_exporter.py` for v1 compat).
- `pipeline_events.py` — structured pipeline events.
- `prompt_loader.py` — prompt/template loading.
- `system_config.py` — system configuration.
- `cost_tracker.py` — cost accounting.
- `logging_config.py` — logging configuration.
- `main_pipeline_orchestrator.py` — pipeline orchestration.

## Legacy v1 packages (compatibility only)

Kept solely so existing Python-only tests keep passing. No new code should target these.

- `intermediate_representation/` -> `ir/`
- `target_ingestion/` -> `ingestion/`
- `verification_engine/` -> `verification/` (`trajectory_exporter.py` re-exports `update_run_metadata_index` from `pipeline_reporting.py`)
- `code_generation/` -> `export/` & `backends/`
- `harness_synthesis/` (`LEGACY` Python-only v1 synthesizer; canonical multi-language synthesis lives in `multilang_pipeline.py`)

## Invariants

- Zero target execution lives inside `src/fuzzer_llm/`.
- The package is machine-agnostic: no personal hosts, IPs, or backends.
- PEP 561 compliant: ships a `py.typed` marker.
