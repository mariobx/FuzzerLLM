# M132: Wire Stateful API Sequences Into Target Context

## Goal
Extend `src/fuzzer_llm/ingestion/target_intel.py` (or separate helper `src/fuzzer_llm/ingestion/sequence_context.py`) so stateful class/struct targets automatically receive `init → mutate → query → cleanup` call-order hints from `stateful_graph.py`.

## Exact File to Create
`src/fuzzer_llm/ingestion/sequence_context.py`

## Exact Public API
```python
from __future__ import annotations

from typing import Any

from fuzzer_llm.ingestion.stateful_graph import ApiSequence, build_stateful_sequences, render_sequence_hint


def build_sequence_index(symbols: list[Any]) -> dict[str, ApiSequence]:
    """Return {container_name: ApiSequence} for all containers with >= 2 methods."""


def sequence_hint_for_symbol(
    symbol: Any,
    index: dict[str, ApiSequence],
) -> str:
    """Return a concise stateful lifecycle hint string for `symbol`, or ''."""
```
- Matches container name from `symbol.qualname.split(".", 1)[0]` when `"."` in `qualname`.
- Returns `render_sequence_hint(seq)` capped at 500 chars.
- **Zero execution, zero network, strict Ruff `E,F,I,UP,B,SIM`.**
