# M46 — Static Seed Corpus Deduplicator & Minimizer

## Target File
`src/fuzzer_llm/ingestion/corpus_deduper.py`

## Requirements
1. `dedupe_and_minimize_seeds(seeds: list[dict[str, Any]], *, max_bytes: int = 8192, similarity_threshold: float = 0.85, max_seeds: int = 16) -> list[dict[str, Any]]`:
   - Zero execution; pure static content dedupe & structural diversity minimization.
   - Step 1: exact SHA-256 deduplication on raw bytes (`bytes.fromhex(content_hex)` or `content_utf8.encode("utf-8")`), keeping the first occurrence (or shorter name if equal).
   - Step 2: compute 3-byte shingle Jaccard similarity (for short inputs < 3 bytes, treat shingle set as `{raw_bytes}`). Skip candidate if Jaccard >= `similarity_threshold` against any already-kept seed.
   - Step 3: sort candidates by `(len(raw_bytes), name)` so compact diverse seeds win first, respecting `max_seeds` and cumulative `max_bytes`.
2. `corpus_stats(seeds: list[dict[str, Any]]) -> dict[str, int]`:
   - Return `{"count": len, "total_bytes": sum_bytes, "max_seed_bytes": max_bytes, "min_seed_bytes": min_bytes}`.
