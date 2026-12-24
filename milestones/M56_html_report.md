# M56 — Standalone Single-File Offline HTML Report Exporter

## Target File
`src/fuzzer_llm/export/html_report.py`

## Requirements
1. `render_html_report(run_root_dir: Path) -> str`:
   - Load `metadata_index.json` plus each target's `reports/quality_score.json` and `reports/static_checks.json` (resilient to missing files).
   - Escape ALL dynamic strings with `html.escape(..., quote=True)` (zero XSS!).
   - Produce a clean self-contained dark-theme HTML5 document (zero external CDN links, inline `<style>` only) showing:
     - Header summary (total targets, GOLD/SILVER/BRONZE/REJECTED counts, avg quality score).
     - Responsive table of targets with tier badge, language, static status, oracle mode, oracle strength, and inline CSS P1–P4 progress bar.
     - Footer note: static-only zero-execution report.
2. `write_html_report(run_root_dir: Path, out_path: Path | None = None) -> Path`:
   - Write to `out_path or (run_root_dir / "report.html")` and return the path.
