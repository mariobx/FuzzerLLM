# M13 — Multi-Language `tree-sitter` CKG, Caller/Test Mining & Target Ranking

> **Read `milestones/INDEX.md` first.** This milestone replaces Python-only AST discovery with a fast, deterministic, 0-token multi-language repository scanner, **Code Knowledge Graph (CKG)**, caller/test usage miner, hard-reject filter, and configurable `priority_score` ranker.

## 1. Dependencies & Goal
- **Depends on:** `M12`.
- **Goal:** Given ANY source directory containing Python, C, C++, Rust, Go, JavaScript, or TypeScript:
  1. Parse every source file safely using `tree-sitter` (NO code execution, NO compiler invocation, NO imports).
  2. Build an in-memory **Code Knowledge Graph (CKG)**: function/method definitions, signatures, parameter types, file paths, call edges (`caller -> callee`), imported symbols, and matching **unit-test usage snippets** (CKGFuzzer + Utopia style).
  3. Run a deterministic 0-token hard-rejecter dropping junk targets.
  4. Compute a tunable `priority_score` (`0`–`100`) and write `target_ranking.json` + human-readable `target_report.md`.
  5. Expose `fuzzerllm rank` CLI command and `--all-targets`, `--min-score`, `--lang`, `--ranking-weights` support for `fuzzerllm fuzz`.

## 2. Hard Bans
- **NO `ROI` naming** anywhere (`target_ranking.json`, `target_report.md`, `priority_score` only).
- **NO target code execution** — never import Python modules, run tests, invoke `cargo`, `go`, `cmake`, or `npm`.
- **NO LLM tokens** in `scanner.py`, `ckg_builder.py`, `filters.py`, or `ranker.py` (strictly 0-token deterministic logic).
- **NO external network access.**

## 3. New Dependencies (`pyproject.toml`)
Add pure-wheel `tree-sitter` packages to `[project].dependencies` (verify install cleanly on Python 3.12 with `uv`/`pip` before locking):
- `tree-sitter>=0.23.0`
- `tree-sitter-language-pack>=0.7.0` *(OR individual official wheels: `tree-sitter-python`, `tree-sitter-c`, `tree-sitter-cpp`, `tree-sitter-rust`, `tree-sitter-go`, `tree-sitter-javascript`, `tree-sitter-typescript` — prefer individual wheels if `tree-sitter-language-pack` is too heavy; lock whichever resolves cleanly without C compiler build on Linux x86_64!)*

## 4. Exact Extension → Language Map (`src/fuzzer_llm/ingestion/scanner.py`)
```python
LanguageId = Literal["python", "c", "cpp", "rust", "go", "js", "ts"]

EXTENSION_TO_LANGUAGE: dict[str, LanguageId] = {
    ".py": "python",
    ".c": "c",
    ".h": "c",        # Reclassify to "cpp" if file contains class/namespace/template keywords or matching .cc/.cpp header dir
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".tsx": "ts",
}

SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".venv", "venv", "node_modules", "target", "build", "dist",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "vendor", "third_party", "fuzz", "crashes", ".archive",
})
```
Max file size skip: `1_048_576` bytes (1 MiB) to avoid minified bundles / generated tables; skip files matching `*.min.js`, `*.bundle.js`, `*.pb.go`, `*.pb.cc`, `*_pb2.py`, `*.d.ts`.

## 5. Exact Pydantic Schemas (`src/fuzzer_llm/ingestion/ckg_builder.py`)
```python
class ParameterInfo(BaseModel):
    name: str
    type_annotation: str = ""
    has_untrusted_shape: bool = False  # bytes/str/char*/uint8_t*/&[u8]/&str/[]byte/Buffer/Uint8Array/Vec<u8>

class SymbolNode(BaseModel):
    target_id: str                     # "<lang>:<rel_posix_path>:<qualname>:<start_line>" (unique! fixes duplicate names)
    language: LanguageId
    file_path: str                     # Relative POSIX path from src_dir
    abs_path: str
    name: str
    qualname: str                      # Class.method or Type.Method or free_func
    kind: Literal["function", "method", "class_init"]
    signature: str
    parameters: list[ParameterInfo] = Field(default_factory=list)
    return_type: str = ""
    start_line: int
    end_line: int
    source_code: str
    imports: list[str] = Field(default_factory=list)
    callee_names: list[str] = Field(default_factory=list)
    is_exported: bool = True
    is_test_file: bool = False
    is_async: bool = False
    has_unsafe: bool = False           # Rust `unsafe`, C/C++ raw ptr arith/memcpy/strcpy/sprintf
    complexity_proxy: int = 1          # Count of branch/loop AST nodes + 1
    loc: int = 1

class UsageSnippet(BaseModel):
    source_file: str
    caller_name: str
    line: int
    is_from_test: bool
    snippet: str                       # Max 25 lines, trimmed around call site

class CodeKnowledgeGraph(BaseModel):
    src_dir: str
    symbols: dict[str, SymbolNode] = Field(default_factory=dict)   # keyed by target_id
    call_edges: list[tuple[str, str]] = Field(default_factory=list)  # (caller_target_id, callee_target_id)
    usage_snippets: dict[str, list[UsageSnippet]] = Field(default_factory=dict)  # target_id -> top 5 snippets (tests first!)
    helper_context: dict[str, str] = Field(default_factory=dict)   # target_id -> bounded <=6000-char context bundle
```

### Bounded Helper Context Builder Rules (CKGFuzzer Style)
For each surviving target, `helper_context[target_id]` concatenates (capped at `6000` chars):
1. File imports / `#include` / `use` declarations.
2. Enclosing class / struct / trait / Go receiver definition header (if method).
3. Up to 3 direct intra-repo callee signatures (bodies omitted if over budget).
4. Up to 3 test/caller `UsageSnippet` blocks (test snippets prioritized over prod callers — Utopia style!).

## 6. Hard-Reject Rules (`src/fuzzer_llm/ingestion/filters.py`)
Every rejected symbol returns `RejectedTarget(target_id, language, file_path, name, reason)`. Exact rules:
1. `test_file`: file path matches `test_*.py`, `*_test.py`, `*_test.go`, `*.test.{js,ts,jsx,tsx}`, `*.spec.{js,ts,jsx,tsx}`, or directory segment in `{"tests", "test", "__tests__", "spec", "benches", "examples"}`.
2. `test_function`: name starts with `test_`, `Test`, `Benchmark`, `Fuzz`, `fuzz_`, `LLVMFuzzerTestOneInput`, or decorated/attributed with `@pytest.fixture`, `#[test]`, `#[cfg(test)]`.
3. `entrypoint_main`: name in `{"main", "__main__", "init"}` or `if __name__ == "__main__"`.
4. `dunder_trivial`: Python `__str__`, `__repr__`, `__eq__`, `__hash__`, `__len__`, or 1-line getter/setter (`return self.x`, `self.x = x`, `return this.x`, `func (x *T) GetFoo() ... { return x.foo }`).
5. `too_small`: `loc < 3` AND `complexity_proxy < 2` (tiny wrapper/constant return).
6. `server_loop`: body contains infinite server/event loop markers (`serve_forever`, `listenAndServe`, `app.listen(`, `http.createServer`, `uvicorn.run`, `TcpListener::bind`).
7. `private_uncalled`: unexported/private (`_foo` in Python, lowercase in Go, non-`pub` in Rust, `static` in C/C++) AND zero intra-repo callers AND not parser-named.
8. `generated_or_migration`: file path contains `migrations/`, `generated/`, or `*.gen.*`.

## 7. Deterministic `priority_score` (`src/fuzzer_llm/ingestion/ranker.py`)
Default weights (overridable via `--ranking-weights weights.yaml` or `.json`):
```python
class RankingWeights(BaseModel):
    untrusted_input: float = 25.0      # Bytes/str/buffer/slice/pointer+len params
    parser_crypto_codec: float = 25.0  # parse/decode/deserialize/unmarshal/read/inflate/verify/lex/tokenize/compile/regex/json/yaml/xml/toml/asn1/proto/tar/zip/png/url/http/sql
    unsafe_or_memory_ops: float = 15.0 # Rust unsafe, C/C++ raw pointers/memcpy/alloc/cast, Go unsafe.Pointer
    complexity: float = 15.0           # Normalized min(complexity_proxy / 15.0, 1.0)
    exported_public_api: float = 10.0  # Public/exported entry surface
    has_test_or_caller_usage: float = 10.0  # Bonus when CKG found real caller/test snippet (higher harness reliability!)
    io_network_penalty: float = -15.0  # Heavy DB/socket/subprocess/sleep side effects
```
Clamp final score to `[0.0, 100.0]`, round to 1 decimal place. Tie-break deterministically by `(language, file_path, start_line, target_id)`.

### Outputs
1. `target_ranking.json`: sorted list of `RankedTarget` (`rank`, `target_id`, `language`, `file_path`, `qualname`, `signature`, `priority_score`, `score_breakdown`, `usage_snippet_count`, `has_test_usage`, `is_exported`, `has_unsafe`, `complexity_proxy`) + `rejected` summary counts + `rejected_targets` array + `weights_used`.
2. `target_report.md`: concise Markdown table of top targets, rejection counts by reason, per-language summary, and exact command hints to generate harnesses (`fuzzerllm fuzz --src-dir ... --all-targets` or `--limit N`).

### Selection Behavior (CLI Contract)
- `--all-targets`: selects **EVERY** target surviving the hard-rejecter (and optional `--min-score` / `--lang`).
- `--limit N`: selects top `N` targets by `priority_score` (default `10` if neither `--all-targets` nor `--limit` is passed; error exit code `2` if both `--all-targets` and `--limit` are passed explicitly).

## 8. Files to Create
- `src/fuzzer_llm/ingestion/__init__.py`
- `src/fuzzer_llm/ingestion/scanner.py`
- `src/fuzzer_llm/ingestion/ckg_builder.py`
- `src/fuzzer_llm/ingestion/filters.py`
- `src/fuzzer_llm/ingestion/ranker.py`
- `src/fuzzer_llm/cli/rank_cmd.py` (wired in `cli/app.py` as `fuzzerllm rank`)
- Tests: `tests/test_scanner.py`, `tests/test_ckg_builder.py`, `tests/test_filters_and_ranker.py` (with tiny multi-language fixture files under `tests/fixtures/multilang/` covering Python, C, C++, Rust, Go, JS, TS).

## 9. Verification Gate
```bash
.venv/bin/ruff check src tests
.venv/bin/pytest tests/test_scanner.py tests/test_ckg_builder.py tests/test_filters_and_ranker.py -q
.venv/bin/fuzzerllm rank --src-dir tests/fixtures/multilang --output-dir /tmp/fuzzerllm-m13-rank
test -f /tmp/fuzzerllm-m13-rank/target_ranking.json && test -f /tmp/fuzzerllm-m13-rank/target_report.md
! grep -rni "\broi\b" src/fuzzer_llm/ingestion/ /tmp/fuzzerllm-m13-rank/
rm -rf /tmp/fuzzerllm-m13-rank
```
