# FuzzerLLM Package Architecture

Canonical package layout for `src/fuzzer_llm/`. The v1 packages are retained only
for compatibility with existing Python-only tests; new code targets the canonical
packages below.

## Canonical packages

| Package | Purpose |
|---------|---------|
| `ir/` | Declarative harness spec (targets, fuzzing strategy, inputs). |
| `ingestion/` | Parse/transform source into a machine-agnostic IR. |
| `backends/` | Language-specific fuzz harness generation (9 languages: Python, C, C++, Rust, Go, JS, TS, Kotlin, Swift). |
| `verification/` | Static checks and anti-cheat validation. |
| `export/` | Harness/spec emission and packaging. |
| `cli/` | Command-line entry points. |
| `kb/` | Knowledge base / reusable rules. |
| `visualizer/` | Pipeline output visualization. |

## Top-level runtime modules

- `multilang_pipeline.py` — multilanguage fuzz pipeline.
- `pipeline_reporting.py` — pipeline result reporting.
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
- `verification_engine/` -> `verification/`
- `code_generation/` -> `export/` & `backends/`
- `harness_synthesis/`

## Invariants

- Zero target execution lives inside `src/fuzzer_llm/`.
- The package is machine-agnostic: no personal hosts, IPs, or backends.
- PEP 561 compliant: ships a `py.typed` marker.
