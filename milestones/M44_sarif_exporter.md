# M44 — SARIF 2.1.0 Exporter for Static Audits, Tautologies & Blockers

## Target File
`src/fuzzer_llm/export/sarif_exporter.py`

## Requirements
1. `build_sarif_document(tool_name: str, tool_version: str, items: list[dict[str, Any]]) -> dict[str, Any]`:
   - Emit valid SARIF 2.1.0 JSON dict with:
     - `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`
     - `"version": "2.1.0"`
     - `"runs": [{"tool": {"driver": {"name": tool_name, "version": tool_version, "rules": ...}}, "results": ...}]`
   - Each input item dict accepts: `rule_id`, `level` (`error`/`warning`/`note`), `message`, `file_path`, `line` (default 1, clamped >=1).
   - Deduplicate `rules[]` by `rule_id`.
2. `write_sarif_report(out_path: Path, items: list[dict[str, Any]], *, tool_name: str = "FuzzerLLM", tool_version: str = "0.4.0") -> Path`:
   - Create parent dirs, write UTF-8 JSON (`indent=2`) + trailing newline, return `out_path`.
3. `collect_audit_sarif_items(run_root_dir: Path) -> list[dict[str, Any]]`:
   - Scan `<run_root_dir>/*/reports/static_checks.json` and `quality_score.json` (sorted, resilient to missing/bad JSON).
   - Convert failed/warning `issues[]` and `findings[]` into item dicts suitable for `write_sarif_report`.
