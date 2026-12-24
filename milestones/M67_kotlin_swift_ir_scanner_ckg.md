# M67 — Extend `LanguageId`, Scanner & CKG Builder for Kotlin and Swift ONLY

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (3 disjoint files)
- **Scope:** ONLY `kotlin` (`.kt`, `.kts`) and `swift` (`.swift`). NO Java, C#, Ruby, PHP, or Lua.

## Part A: `src/fuzzer_llm/ir/harness_spec.py`
Change line 16:
```python
LanguageId = Literal["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]
```

## Part B: `src/fuzzer_llm/ingestion/scanner.py`
1. Change `LanguageId` to:
```python
LanguageId = Literal["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]
```
2. Add to `EXTENSION_TO_LANGUAGE`:
```python
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
```
3. In `is_test_path(rel_posix)`:
   - Recognize `*Test.kt`, `*Tests.kt`, `*Spec.kt`, `*Test.swift`, `*Tests.swift`, and `src/test/` or `Tests/` segments (case-insensitive check for `tests`/`test`).
4. Add `"DerivedData"`, `".gradle"`, `".build"` to `SKIP_DIRS`.

## Part C: `src/fuzzer_llm/ingestion/ckg_builder.py`
Because `tree_sitter_kotlin` and `tree_sitter_swift` are NOT installed in `.venv`, implement pure-Python brace-aware static extractors (zero external dependencies, zero target execution):
1. In `build_ckg(src_dir, files)`:
   - If `sf.language == "kotlin"`: call `_extract_kotlin_symbols(sf, src_text)`.
   - If `sf.language == "swift"`: call `_extract_swift_symbols(sf, src_text)`.
   - Otherwise keep existing tree-sitter path unchanged!
2. `_extract_kotlin_symbols(sf, text) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]`:
   - Collect `import ...` lines as `imports`.
   - Track enclosing `class`/`object`/`interface` name for `qualname` (`Class.method` or `func`).
   - Match `(?:public|private|internal|protected|suspend|inline|override|\s)*fun\s+(?:<[^>]+>\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)(?:\s*:\s*([^\s{=]+))?`
   - Parse parameters (`name: Type`), mark `has_untrusted_shape=True` when type matches `ByteArray|String|CharSequence|InputStream|ByteBuffer` or param name matches `data|buf|payload|raw|input|text|src|blob|chunk`.
   - Find matching `{ ... }` block end line to capture `source_code`, `complexity_proxy` (count `\b(if|else|for|while|when|catch)\b`), `is_exported` (not `private`), `is_async` (`suspend` modifier), `callee_names` (`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(` excluding keywords), and `target_id = f"{sf.rel_path}:{qualname}"`.
3. `_extract_swift_symbols(sf, text) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]`:
   - Collect `import ...` lines as `imports`.
   - Track enclosing `class`/`struct`/`enum`/`actor`/`extension` name for `qualname`.
   - Match `(?:public|private|internal|fileprivate|open|static|class|mutating|override|\s)*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\(([^)]*)\)(?:\s*(?:async|throws|rethrows))*\s*(?:->\s*([^\s{]+))?`
   - Parse parameters (handle Swift `_ name: Type` / `label name: Type` / `name: Type`), mark `has_untrusted_shape=True` when type matches `Data|String|\[UInt8\]|Unsafe.*Pointer|Unsafe.*BufferPointer|Substring` or param name matches `data|buf|payload|raw|input|text|src|blob|chunk`.
   - Capture brace-matched `source_code`, `complexity_proxy` (`if|else|guard|for|while|switch|case|catch`), `is_exported` (not `private`/`fileprivate`), `is_async` (`\basync\b`), `has_unsafe` (`Unsafe|withUnsafe|withoutActuallyEscaping`), `callee_names`, and `target_id = f"{sf.rel_path}:{qualname}"`.

## Verification
- `ruff check src/fuzzer_llm/ir/harness_spec.py src/fuzzer_llm/ingestion/scanner.py src/fuzzer_llm/ingestion/ckg_builder.py`
- `pytest tests/test_ingestion.py -q` (existing tests must keep passing)

## DO NOT
- Do NOT add Java, C#, Ruby, PHP, or Lua.
- Do NOT import `tree_sitter_kotlin` or `tree_sitter_swift`.
