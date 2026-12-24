# M52 — Bundle Reproducibility & Integrity Packager

## Target File
`src/fuzzer_llm/export/repro_packager.py`

## Requirements
1. `write_bundle_checksums(bundle_dir: Path) -> Path`:
   - Walk all regular files inside `bundle_dir` (sorted POSIX relative paths, excluding `checksums.json` itself).
   - Compute SHA-256 hex digest for each file.
   - Write `<bundle_dir>/checksums.json` with `{"schema_version": "1.0", "file_count": N, "sha256": {rel_path: hex_digest}}`.
   - Return `<bundle_dir>/checksums.json`.
2. `verify_bundle_checksums(bundle_dir: Path) -> tuple[bool, list[str]]`:
   - Load `checksums.json`; compare SHA-256 of every listed file and flag missing or mismatched files.
   - Return `(len(errors) == 0, errors)`.
3. `write_reproduce_guide(bundle_dir: Path, target_id: str, language: str, engine: str) -> Path`:
   - Write `<bundle_dir>/reproduce.md` explaining static-only generation, checksum verification (`sha256sum`), and isolated external execution (`./build.sh`, `./run.sh`). Never include secrets or personal hostnames.
