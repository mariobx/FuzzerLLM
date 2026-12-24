# FuzzerLLM

**DSPy-powered, multi-language, static-verified fuzzing harness generator.**

FuzzerLLM scans source repositories using `tree-sitter`, ranks fuzz-worthy targets deterministically (`priority_score`, 0 LLM tokens), synthesizes language-appropriate fuzz harnesses with DSPy, verifies every harness strictly through **static analysis** (zero target code execution), repairs static defects in a cycle-guarded loop, and exports portable bundles (`fuzz_target.*`, `build.sh`, `run.sh`, seed corpus, dictionary, and JSON reports) for you to compile and fuzz inside your own isolated sandbox.

---

## Security Model: Zero Target Execution

FuzzerLLM **never** executes target code or generated harnesses during scanning, synthesis, verification, or export:
- No `subprocess` fuzzer runs, no `cargo check` / `cargo build` (preventing `build.rs` and proc-macro execution), no `go test` / `go build`, no `npm install` / `node <harness>`, and no `cmake` execution.
- Verification uses static parsers and syntax-only checkers exclusively: Python `ast.parse` / `py_compile` / `ruff`, `tree-sitter` grammars across all 7 languages, optional `clang -fsyntax-only` / `clang++ -fsyntax-only` (never linked), optional `gofmt -e`, optional `node --check`, and optional `tsc --noEmit`.
- Missing optional external compilers or linters degrade cleanly to `skipped_tool_missing` rather than failing generation.

---

## Supported Languages & Backends

| Language | Default Engine | Optional Engine | Static Checks | Offline KB |
|---|---|---|---|---|
| **Python** | `atheris` (static-only) | — | AST (11 rules, 21 FDP methods), `py_compile`, optional `ruff` | `references/kb/python/` |
| **C / C++** | `libfuzzer` | `aflpp` | `tree-sitter-c`/`cpp` (10 rules, 16 LLVM FDP methods), optional `clang`/`clang++ -fsyntax-only` | `references/kb/c_cpp/` |
| **Rust** | `cargo-fuzz` + `arbitrary` | `libafl` (scaffold) | `tree-sitter-rust` + `tomllib` (zero `cargo`/`rustc` exec) | `references/kb/rust/` |
| **Go** | `testing-f` | — | `tree-sitter-go`, optional `gofmt -e` | `references/kb/go/` |
| **JavaScript / TypeScript** | `jazzer-js` | — | `tree-sitter-javascript`/`typescript`, optional `node --check` / `tsc --noEmit` | `references/kb/js_ts/` |
| **Kotlin** | `jazzer-jvm` | — | pure-Python parser, optional `kotlinc` | `references/kb/kotlin/` |
| **Swift** | `libfuzzer` | — | pure-Python parser, optional `swiftc -frontend -parse` | `references/kb/swift/` |

All offline KB packs and prompt templates are bundled inside the wheel under `fuzzer_llm/_bundled_data/` — no network fetching occurs at runtime.

---

## Installation

```bash
uv pip install -e ".[dev]"
```

Optional Python Atheris support (for local `doctor` inspection only; core `fuzzerllm` does not require it):

```bash
uv pip install -e ".[atheris]"
```

Requires Python `>=3.11, <3.14`.

---

## Quickstart

### 1. Check Environment & Optional Checkers
```bash
fuzzerllm doctor
```

### 2. Rank Targets Deterministically (0 LLM Tokens)
```bash
fuzzerllm rank --src-dir ./my-repo --output-dir ./rank-out --all-targets
```
Supports all 9 languages (`python,c,cpp,rust,go,js,ts,kotlin,swift`) via `--lang` and writes `target_ranking.json` and `target_report.md` ranked by `priority_score`.

### 3. Generate Static-Verified Harness Bundles
```bash
fuzzerllm fuzz --src-dir ./my-repo --output-dir ./output --model local/your-model --api-base http://127.0.0.1:11434/v1 --lang python,c,cpp --all-targets --heuristic-triage
```

Key flags:
- `--src-dir PATH` or `--url URL` (mutually exclusive)
- `--output-dir PATH`
- `--model TEXT` (or `FUZZER_LLM_MODEL` env var)
- `--lang TEXT` (repeatable or comma-separated: `python,c,cpp,rust,go,js,ts,kotlin,swift`)
- `--reasoning-effort` / `--disable-thinking` (control model reasoning)
- `--oracle-mode` (strict verification path)
- `--html-report` (generate an HTML run report)
- `--ci-pack` / `--export-sarif` (CI packaging and SARIF export)
- `--engine TEXT` (e.g., `libfuzzer`, `aflpp`, `cargo-fuzz`, `libafl`, `testing-f`, `jazzer-js`, `jazzer-jvm`, `atheris`)
- `--all-targets` or `--limit INT` (mutually exclusive; exit `2` if both passed)
- `--min-score FLOAT` (`0.0..100.0`)
- `--ranking-weights PATH` (YAML/JSON override)
- `--heuristic-triage` / `--max-repairs INT` / `--max-tokens INT`
- `--resume` / `-r` (`last`, `N`, or run directory); `--api-key` values are automatically redacted from `output/.last_run`
- `--visualize / --no-visualize`

### 4. Inspect Runs in the Web Visualizer
```bash
fuzzerllm view --run-dir ./output/run_YYYY-MM-DD_HH-MM-SS
```
Covers all 9 languages with language filter pills, `run_summary` banner chips, an OSS-Fuzz compliance badge, stage strip, repair stepper, bounded SSE reconnection, target ranking table (sortable by `priority_score`, language, complexity), static check step matrix, CKG caller/test `UsageSnippet` previews, and tabbed `harness` / `build.sh` / `run.sh` inspection with copy buttons — rendered with strict zero-`innerHTML` DOM construction.

### 5. Run Generated Harnesses Externally
Each target bundle emits standalone `build.sh` and `run.sh` scripts for you to review and run inside your own containerized or sandboxed fuzzing environment.

---

## Additional CLI Subcommands

Beyond `fuzz`, `fuzzerllm` exposes focused subcommands:

- `fuzzerllm triage` — parse, deduplicate, and report crash stack traces (`crash_buckets.json`, `crash_report.md`, and `clusterfuzz_issues.md`).
- `fuzzerllm oss-fuzz-export` — export runs in the OSS-Fuzz bundle format (validates `project_name`, copies harnesses/dicts/seeds recursively, and lints `build.sh`).
- `fuzzerllm audit` — audit a prior run's harnesses and static-check results across all 9 languages using `run_dir/metadata_index.json`.
- `fuzzerllm diff` — diff two run directories to compare harness output.

The canonical package map (module → responsibility, `py.typed` PEP 561) lives in [`src/fuzzer_llm/ARCHITECTURE.md`](src/fuzzer_llm/ARCHITECTURE.md).

---

## Development Verification

```bash
ruff check src tests
pytest --cov=fuzzer_llm --cov-fail-under=85 -q tests/
for f in src/fuzzer_llm/visualizer/static/*.js; do node --check "$f"; done
fuzzerllm doctor
```

---

## License

See [LICENSE](LICENSE) (`MITNC-1.0`).
