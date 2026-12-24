# M42 — Fuzz Introspector–Style Static Blocker Analyzer

## Target File
`src/fuzzer_llm/ingestion/blocker_analyzer.py`

## Requirements
1. `FuzzBlocker(BaseModel)`:
   - `category: Literal["magic_check", "checksum", "length_gate", "state_precondition", "callback_or_thread"]`
   - `evidence: str`
   - `recommendation: str`
2. `BlockerReport(BaseModel)`:
   - `blockers: list[FuzzBlocker] = Field(default_factory=list)`
   - `difficulty: Literal["low", "medium", "high"] = "low"`
   - `def format_prompt_block(self) -> str:` compact bulleted summary (`""` if no blockers).
3. `analyze_fuzz_blockers(symbol: Any) -> BlockerReport`:
   - Inspect `getattr(symbol, "source_code", "") or ""` statically with regex:
     - `magic_check`: hex compare `0x[0-9A-Fa-f]{4,}` or `memcmp(` / `startsWith(` / `HasPrefix(`.
     - `checksum`: `crc32`, `adler32`, `sha256`, `md5`, `checksum`, `hmac`.
     - `length_gate`: strict length checks like `size < N`, `len(data) < N`, `length < N` where N >= 8.
     - `state_precondition`: `initialized`, `is_ready`, `state !=`, `magic !=`, `ctx == NULL`.
     - `callback_or_thread`: `pthread_`, `std::thread`, `mutex`, `callback`, `threading.Lock`, `sync.Mutex`.
   - Cap to 8 deduped blockers. `difficulty`: `low` (0), `medium` (1–2), `high` (>=3).
