# M43 — Dangerous Sink & Attack-Surface Scanner

## Target File
`src/fuzzer_llm/ingestion/sink_scanner.py`

## Requirements
1. `SinkHit(BaseModel)`:
   - `category: str`
   - `pattern: str`
   - `line: int = 0`
   - `severity: Literal["high", "medium", "low"] = "medium"`
2. `scan_dangerous_sinks(language: str, source_code: str) -> list[SinkHit]`:
   - Pure static regex scan per line (1-indexed), deduped by `(category, line)`, capped at 20 hits:
     - `c`/`cpp`: `memory_copy` (`memcpy|memmove|strcpy|strcat|sprintf|gets` -> high), `alloc` (`malloc|calloc|realloc|alloca` -> medium), `exec` (`system|popen|execv|execl` -> high), `format_str` (`printf\s*\(` -> low).
     - `rust`: `unsafe_block` (`\bunsafe\b` -> high), `unwrap` (`\.unwrap\(` -> medium), `command` (`Command::new` -> high).
     - `python`: `deserialization` (`pickle\.loads|yaml\.load\(` -> high), `code_exec` (`\beval\(|\bexec\(` -> high), `subprocess` (`subprocess\.` -> medium), `regex` (`re\.compile|re\.match|re\.search` -> low).
     - `go`: `unsafe_pkg` (`unsafe\.Pointer` -> high), `exec` (`exec\.Command` -> high), `reflect` (`reflect\.` -> low), `deserialization` (`gob\.NewDecoder|json\.Unmarshal` -> low).
     - `js`/`ts`: `code_exec` (`\beval\(|new Function\(` -> high), `child_process` (`child_process` -> high), `prototype` (`__proto__|constructor\.prototype` -> high), `regex` (`new RegExp\(` -> medium).
3. `summarize_sinks(hits: list[SinkHit]) -> dict[str, int]`: return `{category: count}` dict.
