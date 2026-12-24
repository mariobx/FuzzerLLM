# M51 — Static Call-Graph Reachability & Complexity Scorer

## Target File
`src/fuzzer_llm/ingestion/reachability.py`

## Requirements
1. `ReachabilityMetrics(BaseModel)`:
   - `reachable_count: int = 0`
   - `max_depth: int = 0`
   - `branch_density: float = 0.0` (branch keywords per non-empty line, rounded 3 decimals)
   - `unreached_siblings: list[str] = Field(default_factory=list)` (same-file exported symbols not reached)
2. `analyze_reachability(symbol: Any, ckg: Any) -> ReachabilityMetrics`:
   - Build adjacency map from `getattr(ckg, "call_edges", []) or []` (supporting both `(src, dst)` tuples and dicts/objects with `caller`/`callee` or `src`/`dst`).
   - Run BFS from `symbol.target_id` (guard against cycles with `visited` set, max depth 6) to compute `reachable_count` (excluding self) and `max_depth`.
   - Estimate `branch_density` on `symbol.source_code` counting `\b(if|else|elif|for|while|switch|case|match|catch|except)\b` divided by max(non_empty_lines, 1).
   - List up to 8 same-file exported sibling `qualname`s from `ckg.symbols` not in `visited`.
