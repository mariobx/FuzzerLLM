# M29 — Deterministic Constraint Analyzer & AST Dictionary Miner (OSS-Fuzz-Gen Style)

> Inspired by Google's OSS-Fuzz-Gen Function Analyzer Agent (2025–2026) and FuzzBench dictionary best practices — executed with **0 LLM tokens** and **0 target execution**.

## Modules
1. `src/fuzzer_llm/ingestion/constraints.py`:
   - `TargetConstraints` (Pydantic model): `cleanup_pairs: list[str]`, `roundtrip_pair: str | None`, `constructor_hints: list[str]`, `error_types: list[str]`, `suggested_size_guard: int`.
   - `analyze_target_constraints(symbol: SymbolNode, ckg: CodeKnowledgeGraph, src_dir: Path) -> TargetConstraints`:
     - Detects cleanup/ownership pairs in the same repo/language (`cJSON_Parse*` -> `cJSON_Delete`, `malloc`/`calloc`/`strdup` -> `free`, `fopen` -> `fclose`, `new` -> `delete`).
     - Detects paired inverse/round-trip APIs in `ckg.symbols` (`parse`/`loads`/`unmarshal`/`decode`/`read` <-> `print`/`stringify`/`marshal`/`dumps`/`encode`/`format`/`to_string`/`write`).
     - Extracts full multi-line C++ class constructor signatures (`INIReader(`, `explicit `, destructor `~ClassName`), Rust `impl` constructors (`pub fn new`/`from_str`), and Python `__init__` signature.
     - Extracts narrow raised/returned error types from `symbol.source_code` (`raise ValueError`, `SyntaxError`, `RangeError`, `TypeError`).
2. `src/fuzzer_llm/ingestion/dict_miner.py`:
   - `mine_dict_tokens(symbol: SymbolNode, helper_context: str = "", *, max_tokens: int = 40) -> list[str]`:
     - Deterministically extracts real protocol/branch tokens from target + helper source (quoted literals, magic bytes, hex constants, `switch`/`case` labels, comparisons `==`/`!=`), filtering noise and escaping safely for libFuzzer/AFL++ `fuzz.dict`.
