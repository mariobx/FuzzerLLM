# M128: Coverage-Guided Prompt Mutation Feedback (PromptFuzz-Inspired)

## Goal
Create `src/fuzzer_llm/verification/coverage_feedback.py` — inspired by **PromptFuzz (CCS '24)**, analyzes `SmokeResult` + raw libFuzzer log + optional target source to produce structured mutation hints that push low-coverage or blind harnesses deeper on the next iteration.

## Hard Constraints
- Pure Python + imports `SmokeResult` from `fuzzer_llm.verification.smoke_runner`. Zero execution, zero network.
- Must pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`).

## Exact File to Create
`src/fuzzer_llm/verification/coverage_feedback.py`

## Exact Public API

```python
from __future__ import annotations

from dataclasses import dataclass, field

from fuzzer_llm.verification.smoke_runner import SmokeResult


@dataclass(frozen=True)
class CoverageMutationPlan:
    strategy: str  # "fix_instrumentation" | "add_structural_seeds" | "widen_input_len" | "deepen_api_sequence" | "harvest_dict" | "hold"
    priority: int  # 1 (highest) .. 5 (lowest)
    recommended_dict_tokens: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    prompt_block: str = ""
```

### Functions to Implement
1. `extract_recommended_dict_tokens(log_text: str, *, max_tokens: int = 24) -> list[str]`
   - Extracts quoted strings appearing between `Recommended dictionary.` and `End of recommended dictionary.` in libFuzzer stderr logs.
   - Deduplicates while preserving order, skipping pure null/0xFF junk tokens (where every byte is `\000` or `\377` or `\001`), returning at most `max_tokens`.
2. `build_coverage_mutation_plan(result: SmokeResult, *, raw_log: str = "", min_cov_edges: int = 20, target_is_stateful: bool = False) -> CoverageMutationPlan`
   - If `result.blind_warning` or `result.status == "passed_blind"`: `strategy="fix_instrumentation"`, `priority=1`.
   - Else if `result.cov_edges < min_cov_edges` and `result.execs > 100`: `strategy="add_structural_seeds"`, `priority=2` (suggest boundary, malformed, nested, unicode, and format-specific seeds).
   - Else if `"lim: "` in `raw_log` and parsed final `lim:` <= 64 and `result.execs > 1000`: `strategy="widen_input_len"`, `priority=2` (suggest `-len_control=0` or larger initial structural seeds).
   - Else if `target_is_stateful` and `result.cov_edges < min_cov_edges * 3`: `strategy="deepen_api_sequence"`, `priority=3` (suggest multi-step state transitions via `FuzzedDataProvider`).
   - Else if `recommended_dict_tokens` non-empty: `strategy="harvest_dict"`, `priority=4`.
   - Else: `strategy="hold"`, `priority=5`.
   - Builds concise `prompt_block` (<= 1,200 chars) suitable for injecting into the next synthesis/repair prompt.
3. `compute_coverage_efficiency(result: SmokeResult) -> float`
   - Returns `round(result.cov_edges / max(1.0, result.duration_seconds), 2)` (edges discovered per second; `0.0` if `cov_edges == 0`).

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/verification/coverage_feedback.py`
- Import + unit test covering dict extraction and every `CoverageMutationPlan.strategy` branch.
