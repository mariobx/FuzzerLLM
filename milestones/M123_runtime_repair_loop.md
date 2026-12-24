# M123: Runtime Feedback Formatter & Crash Classifier

## Goal
Create `src/fuzzer_llm/verification/runtime_feedback.py` — inspired by **PromptFuzz** (feedback-guided harness evolution) and **OSS-Fuzz-Gen** (context-based crash validation), converts a `SmokeResult` into crisp repair prompts for the LLM and classifies whether a failure is a **harness defect** (repairable!) vs a **real target bug candidate** (triage!).

## Hard Constraints
- Pure Python + imports `SmokeResult` from `fuzzer_llm.verification.smoke_runner`. Zero execution, zero network.
- Concise, modular helpers. Must pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`).

## Exact File to Create
`src/fuzzer_llm/verification/runtime_feedback.py`

## Exact Public API

```python
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from fuzzer_llm.verification.smoke_runner import SmokeResult

FailureBucket = Literal[
    "ok",
    "harness_defect",
    "oracle_too_strict",
    "instrumentation_blind",
    "target_bug_candidate",
    "resource_limit",
    "skipped",
]


@dataclass(frozen=True)
class RuntimeDiagnosis:
    bucket: FailureBucket
    needs_repair: bool
    summary: str
    hints: list[str] = field(default_factory=list)
    repair_prompt_block: str = ""
```

### Functions to Implement
1. `diagnose_smoke_result(result: SmokeResult, *, target_callable: str = "") -> RuntimeDiagnosis`
   - `passed_with_cov` -> `bucket="ok"`, `needs_repair=False`
   - `sandbox_unavailable` / `unsupported_language` -> `bucket="skipped"`, `needs_repair=False`
   - `passed_blind` -> `bucket="instrumentation_blind"`, `needs_repair=True`, actionable hint: move target-package imports inside `with atheris.instrument_imports():` (or verify coverage flags/seeds).
   - `dict_error` -> `bucket="harness_defect"`, `needs_repair=True`, hint: use `\x0A`, `\x0D`, `\x09` hex escapes in `fuzz.dict`, never raw `\n`/`\t`.
   - `compile_error` -> `bucket="harness_defect"`, `needs_repair=True`.
   - `runtime_error`:
     - If `error_kind` in `("NameError", "ImportError", "ModuleNotFoundError")`: `harness_defect`, `needs_repair=True`, hint to add missing import to `extra_imports`.
     - If `error_kind` in `("TypeError", "AttributeError")` and `"atheris_harness.py"` appears in `stderr_tail` (or `execs <= 2`): `harness_defect`, `needs_repair=True`, hint to match exact parameter names/signature.
     - Otherwise `target_bug_candidate`, `needs_repair=False`.
   - `oracle_failure`:
     - If `execs <= 200` and (`"lossless"` in `error_summary.lower()` or `"whitespace"` in `error_summary.lower()` or `"AssertionError"` in `error_kind`): `oracle_too_strict`, `needs_repair=True`, hint to relax over-strict round-trip/lossless assertions (parsers/splitters often normalize whitespace).
     - Otherwise `target_bug_candidate`, `needs_repair=False` (late assertion failure after hundreds/thousands of execs is worth human triage!).
   - `timeout` / `oom`:
     - `resource_limit`, `needs_repair=False` (worth human triage as potential ReDoS/DoS/memory bug, include `slowest_unit_sec` & `crash_artifact`!).
   - `crash_candidate`:
     - `target_bug_candidate`, `needs_repair=False`.
2. `format_runtime_feedback_for_repair(result: SmokeResult, diagnosis: RuntimeDiagnosis) -> str`
   - Returns a compact, structured text block (<= 1,500 chars) suitable for appending to the Stage 3–5 repair prompt: status, execs, cov/ft, error kind/line, bucket, and bulleted actionable hints. Never includes full raw env or huge traces.
3. `summarize_smoke_batch(results: list[SmokeResult]) -> dict[str, object]`
   - Aggregates counts by `status` and `bucket`, total execs, avg/max `cov_edges`, count of `needs_repair`, and list of `target_bug_candidates` (`bundle_dir`, `status`, `error_kind`, `crash_artifact`, `execs`).

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/verification/runtime_feedback.py`
- Import + unit test across every `SmokeStatus` -> `FailureBucket` mapping.
