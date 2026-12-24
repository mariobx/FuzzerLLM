# M14 — Language-Agnostic `HarnessSpec` IR, Backend Registry, Static Engine & Bundle Exporter

> **Read `milestones/INDEX.md` first.** This milestone builds the pluggable multi-language spine that every language backend (`M15`–`M19`) plugs into.

## 1. Dependencies & Goal
- **Depends on:** `M12` and `M13`.
- **Goal:** Build:
  1. `HarnessSpec` language-agnostic IR (`src/fuzzer_llm/ir/harness_spec.py`).
  2. `StaticCheckStep` / `StaticAuditReport` models (`src/fuzzer_llm/ir/static_checks.py`).
  3. `LanguageBackend` Protocol + `BackendRegistry` (`src/fuzzer_llm/backends/base.py`).
  4. Multi-language offline BM25 KB loader (`src/fuzzer_llm/kb/kb_loader.py` loading `references/kb/<lang_dir>/`).
  5. Pure static verification engine + anti-weakening regression guard + cycle-aware DSPy repair loop (`src/fuzzer_llm/verification/`).
  6. Portable harness bundle exporter (`src/fuzzer_llm/export/bundle_exporter.py`).

## 2. Hard Bans
- **ZERO execution of target code or generated harnesses.**
- **NO `ROI` naming.**
- **NO `atheris` imports** in any module of `M14`.
- **NO language-specific hardcoding** in `static_engine.py`, `repair_loop.py`, `regression_guard.py`, or `bundle_exporter.py` — delegate via `LanguageBackend`.

## 3. Exact Pydantic Schemas

### `src/fuzzer_llm/ir/harness_spec.py`
```python
FuzzStrategy = Literal[
    "stateless_function",
    "stateful_object",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]

class SeedInputSpec(BaseModel):
    name: str
    content_utf8: str | None = None
    content_hex: str | None = None

class HarnessSpec(BaseModel):
    schema_version: Literal["2.0"] = "2.0"
    target_id: str
    language: LanguageId
    engine: str = "default"            # python: atheris | c/cpp: libfuzzer|aflpp | rust: cargo-fuzz|libafl | go: testing-f | js/ts: jazzer-js
    is_fuzzable: bool = True
    ineligibility_reason: str | None = None
    strategy: FuzzStrategy = "stateless_function"
    target_import_or_header: str       # Python module, C/C++ #include path, Rust crate::mod, Go import path, JS/TS module path
    target_callable: str               # Exact function/method symbol called by harness
    container_type: str | None = None  # Class / struct / receiver type when stateful
    extra_imports: list[str] = Field(default_factory=list)
    expected_errors: list[str] = Field(default_factory=list)  # Expected parser/validation errors (never fatal/broad catch-all)
    helper_code: str = ""
    harness_body: str = ""             # ONLY the fuzz-target body; backend wraps entrypoint deterministically
    invariants: list[str] = Field(default_factory=list)
    seed_inputs: list[SeedInputSpec] = Field(default_factory=list)
    dict_tokens: list[str] = Field(default_factory=list)
    max_len: int = Field(default=4096, ge=16, le=1048576)

    def canonical_hash(self) -> str:
        payload = self.model_dump(exclude={"ineligibility_reason", "invariants"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```

### `src/fuzzer_llm/ir/static_checks.py`
```python
CheckStatus = Literal["passed", "failed", "warning", "skipped_tool_missing"]

class ValidationIssue(BaseModel):
    code: str
    message: str
    severity: Literal["error", "warning"] = "error"
    line: int = 0
    column: int = 0

class StaticCheckStep(BaseModel):
    name: str                          # e.g. "tree_sitter_parse", "anti_cheat_ast", "clang_fsyntax_only", "node_check"
    status: CheckStatus
    tool_used: str = "builtin"
    issues: list[ValidationIssue] = Field(default_factory=list)
    duration_ms: int = 0
    note: str = ""

class StaticAuditReport(BaseModel):
    language: LanguageId
    engine: str
    overall_status: Literal["CLEAN", "HARNESS_DEFECT", "WARNING_ONLY"]
    steps: list[StaticCheckStep] = Field(default_factory=list)
    api_calls: list[str] = Field(default_factory=list)      # Verified FDP/Arbitrary/testing.F calls used
    calls_target: bool = False
    has_assertions: bool = False
    error_count: int = 0
    warning_count: int = 0
    skipped_count: int = 0

    def format_diagnostic(self) -> str:
        """Compact diagnostic string fed back to DSPy repair."""
        ...
```

## 4. Exact `LanguageBackend` Protocol (`src/fuzzer_llm/backends/base.py`)
```python
@dataclass(frozen=True)
class EmittedFile:
    rel_path: str                      # POSIX relative path inside the target bundle dir
    content: str
    executable: bool = False

class LanguageBackend(Protocol):
    language: LanguageId
    supported_engines: tuple[str, ...]
    default_engine: str
    kb_subdir: str                     # e.g. "python", "c_cpp", "rust", "go", "js_ts"
    allowed_api_methods: frozenset[str]

    def doctor_checks(self) -> list[dict[str, str]]:
        """Return [{"tool": ..., "status": "ok"|"missing_optional", "note": ...}]. Never fail on optional tools."""
        ...

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        """Pure AST / tree-sitter + anti-cheat validation (no external exec)."""
        ...

    def emit_files(self, spec: HarnessSpec, symbol: SymbolNode, usage_snippets: list[UsageSnippet]) -> list[EmittedFile]:
        """Deterministically wrap spec into harness + manifest + build.sh + run.sh. Byte-identical for identical spec."""
        ...

    def run_static_checks(self, spec: HarnessSpec, emitted_files: list[EmittedFile], bundle_dir: Path, src_dir: Path) -> StaticAuditReport:
        """Run builtin AST/tree-sitter + SAFE syntax-only external checks (never link, never execute target/harness!)."""
        ...
```
Registry functions: `register_backend(backend)`, `get_backend(language) -> LanguageBackend`, `list_languages() -> list[LanguageId]`.

## 5. Multi-Language Offline KB Loader (`src/fuzzer_llm/kb/kb_loader.py`)
- Reuse the Okapi BM25 implementation from `kb/atheris_kb.py` verbatim.
- `load_language_kb(kb_subdir: str, kb_root: Path | None = None) -> KnowledgeBase`
- Reads `references/kb/<kb_subdir>/**/*.{md,py,c,cc,h,rs,go,js,ts}` (fallback `src/fuzzer_llm/_bundled_data/kb/<kb_subdir>`).
- Zero vector DB, zero embeddings, zero network calls.

## 6. Verification Engine & Repair Loop (`src/fuzzer_llm/verification/`)
1. `static_engine.py`:
   - `verify_spec_statically(backend, spec, symbol, usage_snippets, staging_dir, src_dir) -> tuple[list[EmittedFile], StaticAuditReport]`.
   - Always writes emitted files to a clean temp staging dir ONLY for syntax-only tools (e.g., `clang -fsyntax-only`, `node --check`, `gofmt -e`), deletes staging dir in `finally`, NEVER executes any file in `staging_dir` or `src_dir`.
   - `overall_status`: `"HARNESS_DEFECT"` if any step has `status == "failed"` or `error_count > 0`; `"WARNING_ONLY"` if zero errors and `warning_count > 0`; else `"CLEAN"`.
2. `regression_guard.py`:
   - Rejects repair attempts that:
     - Change `target_callable`, `target_import_or_header`, or `language`.
     - Drop `calls_target` from `True` to `False`.
     - Reduce verified `api_calls` to zero.
     - Add broad/forbidden error swallowing or weaken `expected_errors` with fatal types.
3. `dspy_harness_repair.py` & `repair_loop.py`:
   - Re-use single-turn `dspy.Predict` + `with dspy.context(lm=lm):` + `model_type="chat"`.
   - Canonical SHA-256 cycle detection (`seen_hashes`) bumps `temperature = max(0.5, temp)` and warns the LLM to change strategy.
   - Stops cleanly once `overall_status == "CLEAN"` (or `"WARNING_ONLY"` after optional retries) or `max_repairs` is hit.

## 7. Portable Bundle Exporter (`src/fuzzer_llm/export/bundle_exporter.py`)
Exact per-target output layout (under `<output_dir>/<run_id>/<lang>_<slug>/`):
```text
<bundle_dir>/
  <harness + manifest + build.sh + run.sh emitted by backend>
  seeds/
    seed_000.bin (or .txt)
  fuzz.dict                            # libFuzzer/AFL++ dictionary format (escaped quoted tokens)
  context/
    symbol.json
    usage_snippets.json
    triage_decision.json
  reports/
    static_checks.json                 # Full StaticAuditReport
    repair_history.json                # All attempts + hashes + diagnostics + regressions blocked
    target_report.md                   # Human-readable summary + exact command user runs externally
  trajectory/
    <slug>_trajectory.json             # Complete resumable run record (NO SFT/DPO fields!)
```
- `build.sh` and `run.sh` get `chmod 0o755` (`executable=True`).
- Always start emitted shell scripts with `#!/usr/bin/env bash` and `set -euo pipefail`.
- Never embed secrets or execute `build.sh`/`run.sh`.

## 8. Synthesis Prompt Parameterization
Update `prompts/02_harness_synthesis.md` to accept `{language}`, `{engine}`, `{allowed_api_list}`, and `{usage_snippets}` cleanly via `HarnessSynthesisSignature` in `src/fuzzer_llm/synthesis/dspy_harness_synthesizer.py`. Keep 1-shot `SchemaCorrectionSignature` (`prompts/03_schema_self_correction.md`).

## 9. Tests & Verification Gate
- Tests: `tests/test_ir_and_registry.py`, `tests/test_kb_loader.py`, `tests/test_static_engine_and_guard.py`, `tests/test_bundle_exporter.py` (using a minimal deterministic fake in-memory test backend inside `tests/` — never inside `src/`!).
- Verify:
  ```bash
  .venv/bin/ruff check src tests
  .venv/bin/pytest tests/test_ir_and_registry.py tests/test_kb_loader.py tests/test_static_engine_and_guard.py tests/test_bundle_exporter.py -q
  ```
