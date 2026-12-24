# M41 — SARIF 2.1.0 Importer & Sink Prioritizer

## Target File
`src/fuzzer_llm/ingestion/sarif_loader.py`

## Requirements
1. `SarifFinding(BaseModel)`:
   - `rule_id: str`
   - `level: str = "warning"`
   - `message: str = ""`
   - `file_path: str = ""`
   - `start_line: int = 0`
   - `boost: float = 0.0`
2. `load_sarif_findings(sarif_path: Path) -> list[SarifFinding]`:
   - Parse SARIF 2.1.0 JSON (`runs[].results[]`).
   - Normalize `artifactLocation.uri` (strip leading `file://` and `./`).
   - Map `level` to boost: `error` -> `20.0`, `warning` -> `10.0`, `note` -> `4.0`, other -> `2.0`.
   - Return `[]` if file missing/invalid JSON/malformed safely (never crash).
3. `compute_sarif_boost(symbol: Any, findings: list[SarifFinding]) -> tuple[float, list[SarifFinding]]`:
   - Match findings whose `file_path` equals or is a suffix of `symbol.file_path` (normalized POSIX slashes) and whose `start_line` is `0` or within `[symbol.start_line, symbol.end_line]`.
   - Return `(min(sum(f.boost), 40.0), matched_findings)`.
