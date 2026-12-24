# M39 — Header-Only C++ Macro/Template Context Extractor (Local-Model-Built)

## Owner
Dispatch to **Ananke** (`unsloth/ornith` or `unsloth/cascade`, no-think). Host does NOT write implementation code.

## Target File
- **ONLY** `src/fuzzer_llm/ingestion/cpp_context.py`

## Requirements
1. `CppHeaderContext(BaseModel)`:
   - `enclosing_scopes: list[str] = Field(default_factory=list)` (namespaces, enclosing `struct`/`class`, `template<...>` lines)
   - `typedefs: list[str] = Field(default_factory=list)` (matching `typedef` / `using` aliases near target)
   - `macro_guards: list[str] = Field(default_factory=list)` (`#define` / `#ifdef` guards referenced in target body)
   - `sample_call_sites: list[str] = Field(default_factory=list)` (up to 4 lines from repo tests/examples invoking `symbol.name(`)
   - `def format_context(self) -> str:` compact <=1400-char context block (`""` if empty).
2. `extract_cpp_header_context(symbol: Any, src_dir: Path, *, max_chars: int = 1400) -> CppHeaderContext`:
   - Works on header-only single-file C++ libraries (like `SimpleIni.h`) where `SI_UTF8` or template classes are nested inside `#ifdef` or `typedef` blocks.
   - Skip `.git` and unreadable files gracefully; zero execution; ruff-clean, typed, under 180 lines.
