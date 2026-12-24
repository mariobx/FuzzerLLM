# M144: Champion-Preserving Evolutionary Coverage Loop (PromptFuzz + PromeFuzz)

## Goal
Create `src/fuzzer_llm/verification/evolve_loop.py` — iteratively mutates a harness using **uncovered branch gaps (`M142`)**, **recommended dict tokens (`M128`)**, and **runtime feedback (`M123`)**, keeping a candidate **only if** coverage strictly improves (`cov_edges > champion.cov_edges`) or a new high-confidence crash is found! Writes `reports/evolution_history.json`.

## Exact File to Create
`src/fuzzer_llm/verification/evolve_loop.py`

## Exact Public API
```python
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.smoke_runner import SmokeResult


@dataclass
class EvolutionGeneration:
    generation: int
    accepted: bool
    status: str
    cov_edges: int
    features: int
    execs: int
    reason: str


@dataclass
class EvolutionResult:
    bundle_dir: str
    generations_run: int
    initial_cov: int
    final_cov: int
    accepted_count: int
    improved: bool
    history: list[EvolutionGeneration] = field(default_factory=list)


def evolve_harness(
    bundle_dir: Path,
    *,
    harness_filename: str,
    verify_fn: Callable[[Path], SmokeResult],
    mutate_fn: Callable[[str, SmokeResult, str], str | None],
    gap_fn: Callable[[Path], str] | None = None,
    generations: int = 3,
) -> EvolutionResult:
    """Champion-preserving evolutionary loop; restores champion source if mutant regresses."""
```
- Backs up champion harness text before each mutation; restores it verbatim if mutant is `None`, syntax-invalid, or fails to strictly beat `(champion.cov_edges, champion.features)` (or find a new `crash_candidate` when champion didn't!).
- Persists `bundle_dir / "reports" / "evolution_history.json"`.
- **Zero hardcoded models/keys, pure injectable callbacks, strict Ruff `E,F,I,UP,B,SIM`.**
