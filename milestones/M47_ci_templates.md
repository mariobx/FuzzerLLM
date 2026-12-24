# M47 — CI Integration Pack Generator (ClusterFuzzLite & GitLab CI)

## Target File
`src/fuzzer_llm/export/ci_templates.py`

## Requirements
Pure string-rendering static templates (zero execution, zero network, machine-agnostic):
1. `render_github_clusterfuzzlite_yml(language: str, *, fuzz_seconds: int = 300) -> str`:
   - Valid GitHub Actions YAML workflow running ClusterFuzzLite (`google/clusterfuzzlite/actions/build_fuzzers@v1` and `run_fuzzers@v1`) on `pull_request` and weekly `schedule`.
   - Map `c`/`cpp` -> `c++`, `js`/`ts` -> `javascript`, keep `python`/`rust`/`go`.
   - Sanitizers: `address` (go) or `address` + `undefined`.
2. `render_gitlab_ci_fuzz_yml(language: str, target_rel_path: str) -> str`:
   - Static GitLab CI YAML snippet defining a `fuzz` stage job with placeholder container image and non-destructive artifact upload (`crashes/`, `reports/`).
3. `write_ci_pack(out_dir: Path, language: str, target_rel_path: str, *, fuzz_seconds: int = 300) -> list[Path]`:
   - Write `.github/workflows/clusterfuzzlite.yml` and `.gitlab-ci-fuzz.yml` inside `out_dir`, creating parent dirs; return list of written paths.
