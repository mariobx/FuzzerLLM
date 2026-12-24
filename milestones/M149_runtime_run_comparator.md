# M149: Runtime-Truth Run Comparator (`fuzzerllm compare`)

## Goal
Create `src/fuzzer_llm/verification/run_compare.py` — compares two run directories on **verified runtime truth** (`smoke_summary.json`, per-bundle `reports/smoke_verify.json`, `reports/crash_validation.json`, `reports/evolution_history.json`, and `run_summary.json` cost), showing coverage deltas, blind deltas, unique crash deltas, and winner summary.

## Exact File to Create
`src/fuzzer_llm/verification/run_compare.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class RunMetrics:
    run_dir: str
    model: str
    total_targets: int
    static_gold: int
    smoke_total: int
    cov_pass: int
    blind: int
    crash_candidates: int
    high_conf_bugs: int
    total_execs: int
    avg_cov: float
    cost_usd: float


@dataclass(frozen=True)
class TargetDelta:
    slug: str
    status_a: str
    status_b: str
    cov_a: int
    cov_b: int
    cov_delta: int
    execs_a: int
    execs_b: int


@dataclass(frozen=True)
class RunComparison:
    run_a: RunMetrics
    run_b: RunMetrics
    cov_pass_delta: int
    blind_delta: int
    high_conf_bug_delta: int
    avg_cov_delta: float
    cost_delta_usd: float
    improved_targets: list[TargetDelta] = field(default_factory=list)
    regressed_targets: list[TargetDelta] = field(default_factory=list)


def load_run_metrics(run_dir: Path) -> RunMetrics:
    """Load static + runtime metrics from a run directory without executing anything."""


def compare_runs(run_a: Path, run_b: Path) -> RunComparison:
    """Compute runtime-truth delta between run_a (baseline) and run_b (candidate)."""


def format_comparison_markdown(cmp: RunComparison) -> str:
    """Render a clean Markdown scoreboard diff table."""
```
- Gracefully handle missing `smoke_summary.json` / `crash_validation.json` / `run_summary.json` (default zeros, never crash).
- Prefer per-bundle `reports/smoke_verify.json` when present so single-target evolved runs also compare cleanly.
- **Strict Ruff `E,F,I,UP,B,SIM`, zero exec.**
