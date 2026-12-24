# M18 — Go Backend (Native `go test -fuzz` / `testing.F`)

> **Read `milestones/INDEX.md`, `M14`, and `M15` first.** Remember: `go` is **not** installed on this host (verified 2026-12-24). Pure-Python `tree-sitter-go` checks MUST always pass; `gofmt -e` is strictly optional.

## 1. Dependencies & Goal
- **Depends on:** `M15`.
- **Goal:** Create `src/fuzzer_llm/backends/go/` implementing `GoFuzzBackend` (`language = "go"`, `supported_engines = ("testing-f",)`, `default_engine = "testing-f"`, `kb_subdir = "go"`), plus offline KB under `references/kb/go/`.

## 2. Hard Bans
- **NEVER run `go test`, `go build`, `go run`, `go generate`, or `go mod tidy`** on target repos or generated harnesses.
- **ONLY `gofmt -e`** (optional, parse-only, zero execution!) if `shutil.which("gofmt")` is present.

## 3. Exact Allowed `testing.F` Argument Types (Verified From `go.dev/security/fuzz/`)
```python
GO_ALLOWED_FUZZ_TYPES: frozenset[str] = frozenset({
    "string", "[]byte",
    "int", "int8", "int16", "int32", "rune", "int64",
    "uint", "uint8", "byte", "uint16", "uint32", "uint64",
    "float32", "float64",
    "bool",
})
```
*(`f.Add(...)` arguments MUST match the exact order and types of `f.Fuzz(func(t *testing.T, ...) { ... })` parameters!)*

## 4. Exact Anti-Cheat & Safety Rules (`validator.py`)
1. `tree_sitter_parse`: parse emitted `_test.go` with `tree-sitter-go`; zero `ERROR` / `MISSING` nodes.
2. `entrypoint_present`: exported function named `func Fuzz<Name>(f *testing.F)` calling `f.Fuzz(func(t *testing.T, ...) { ... })`.
3. `valid_fuzz_arg_types`: every parameter after `t *testing.T` in `f.Fuzz(...)` MUST be in `GO_ALLOWED_FUZZ_TYPES` (reject structs, maps, pointers, slices other than `[]byte`, `any`).
4. `forbidden_imports`: block `"os/exec"`, `"syscall"`, `"net/http/httptest"` (unless strategy is `mock_isolated`), `"math/rand"`, `"crypto/rand"` inside the fuzz body (non-determinism!).
5. `forbidden_calls`: block `time.Now(`, `t.Skip(` unconditional at top of fuzz closure, `os.Exit(`, `os.RemoveAll(`.
6. `empty_recover`: block `recover()` inside an empty/no-op `defer func() { recover() }()` swallowing panics.
7. `target_not_called`: `spec.target_callable` must be called inside the `f.Fuzz` callback.
8. `input_ignored`: every fuzz parameter after `t *testing.T` must be referenced or flagged (warning for unused parameter).
9. `seed_arity_match`: every `f.Add(...)` call must have the exact same argument count as the `f.Fuzz` parameters minus `t *testing.T`.

## 5. Static Check Chain (`run_static_checks`)
1. `tree_sitter_parse` (`builtin`, always runs).
2. `go_anti_cheat` (`builtin`, always runs).
3. `gofmt_syntax_only` (optional, `shutil.which("gofmt")`): `gofmt -e <harness_path>` (stdout discarded, checks exit code 0 & empty stderr). Report `skipped_tool_missing` cleanly when `gofmt` is absent!

## 6. Exact Emitted Files
- `<slug>_fuzz_test.go`: `package <pkg>_test` (or target package if unexported), `import ("testing"; ...)`, `func Fuzz<PascalSlug>(f *testing.F)`, `f.Add(...)` seeds, `f.Fuzz(func(t *testing.T, ...) { ... })`.
- `build.sh` (`chmod 0o755`): runs `gofmt -w <slug>_fuzz_test.go` and `go vet .` (for user to execute externally!).
- `run.sh` (`chmod 0o755`): runs `go test -v -fuzz=^Fuzz<PascalSlug>$ -fuzztime=60s .`.
- `testdata/fuzz/Fuzz<PascalSlug>/seed_000`: note Go's native `go test fuzz v1` corpus file header (`go test fuzz v1\nstring("...")\n`) generated deterministically from `spec.seed_inputs`!

## 7. Files to Create
- `references/kb/go/01_testing_f_rules.md`
- `references/kb/go/02_seed_corpus_format.md`
- `references/kb/go/03_parser_example_test.go`
- `src/fuzzer_llm/backends/go/{__init__,backend,validator,emitter}.py`
- `tests/test_go_backend.py` (all 9 rules, `GO_ALLOWED_FUZZ_TYPES` rejection of structs/maps, `seed_arity_match`, `go test fuzz v1` corpus format, byte-identical output, gracefully passes with `go` absent).

## 8. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_go_backend.py -q
```
