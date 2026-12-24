# M133: Wire Directed Call-Graph Distances & Export

## Goal
Create `src/fuzzer_llm/export/directed_runner.py` connecting `directed_distance.py` and `directed_export.py` so any `fuzzerllm fuzz` run automatically writes AFLGo `distance.cfg.txt` and `libafl_targets.json` under `<run_dir>/directed/`.

## Exact File to Create
`src/fuzzer_llm/export/directed_runner.py`

## Exact Public API
```python
from __future__ import annotations

from pathlib import Path
from typing import Any

from fuzzer_llm.export.directed_export import write_directed_bundle
from fuzzer_llm.ingestion.directed_distance import compute_callgraph_distances, rank_by_distance


def export_directed_artifacts(
    symbols: list[Any],
    target_ids: set[str],
    out_dir: Path,
    *,
    top_n: int = 20,
) -> dict[str, Any]:
    """Build (caller, callee) edges from symbol callee_names, compute BFS distances, and export files."""
```
- Extracts `(caller_id, callee_name)` edges from `sym.target_id` / `sym.qualname` and `sym.callee_names`.
- Resolves bare callee names to matching `sym.target_id` where unambiguous.
- Calls `compute_callgraph_distances(edges, target_ids)` and `write_directed_bundle(distances, out_dir)`.
- Returns `{"distance_cfg": str(cfg_path), "libafl_targets": str(json_path), "node_count": len(distances), "top_nodes": rank_by_distance(distances, top_n=top_n)}`.
- **Zero execution, zero network, strict Ruff `E,F,I,UP,B,SIM`.**
