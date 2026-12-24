# M135: Closed-Loop Runtime Repair (`fuzzerllm verify --repair`)

## Goal
Create `src/fuzzer_llm/verification/smoke_repair.py` implementing a **PromptFuzz-inspired** closed-loop smoke-verify → diagnose → LLM-repair → re-verify driver using `smoke_runner.py`, `runtime_feedback.py`, and `coverage_feedback.py`.

## Exact File to Create
`src/fuzzer_llm/verification/smoke_repair.py`

## Exact Public API
```python
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.runtime_feedback import RuntimeDiagnosis
from fuzzer_llm.verification.smoke_runner import SmokeResult


@dataclass
class RepairLoopResult:
    bundle_dir: str
    attempts: int
    initial_result: SmokeResult
    final_result: SmokeResult
    initial_diagnosis: RuntimeDiagnosis
    final_diagnosis: RuntimeDiagnosis
    improved: bool
    history: list[dict[str, object]] = field(default_factory=list)


def run_smoke_repair_loop(
    bundle_dir: Path,
    *,
    repair_fn: Callable[[Path, SmokeResult, RuntimeDiagnosis, str], bool],
    verify_fn: Callable[[Path], SmokeResult],
    max_repairs: int = 2,
    raw_log_fn: Callable[[SmokeResult], str] | None = None,
) -> RepairLoopResult:
    ...
```
- Runs `verify_fn(bundle_dir)` -> `diagnose_smoke_result(result)`.
- While `diagnosis.needs_repair` and `attempts < max_repairs`:
  - Computes coverage mutation prompt block via `build_coverage_mutation_plan(result, raw_log=...)`.
  - Calls `repair_fn(bundle_dir, result, diagnosis, coverage_block)`. If it returns `False`, stops cleanly.
  - Re-runs `verify_fn(bundle_dir)` and records attempt history.
- Marks `improved = True` if final status is `"passed_with_cov"` and initial wasn't, OR `final.cov_edges > initial.cov_edges`, OR bucket changed from repairable defect to `"ok"`/`"target_bug_candidate"`.
- **Zero hardcoded models/keys, pure injectable callbacks, strict Ruff `E,F,I,UP,B,SIM`.**
