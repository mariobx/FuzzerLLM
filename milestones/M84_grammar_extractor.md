# M84 — Parser Token & Grammar Extractor (`src/fuzzer_llm/ingestion/grammar_extractor.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/ingestion/grammar_extractor.py`

## Exact Spec
Pure-Python static extractor (zero execution, zero network).
- Pydantic model `GrammarRule(BaseModel)`: `nonterminal: str`, `productions: list[list[str]]`
- Pydantic model `ExtractedGrammar(BaseModel)`: `language: str`, `target_id: str`, `start_symbol: str = "root"`, `terminals: list[str] = Field(default_factory=list)`, `rules: list[GrammarRule] = Field(default_factory=list)`
- Function `extract_grammar_from_source(source_code: str, *, language: str = "unknown", target_id: str = "target", max_terminals: int = 64) -> ExtractedGrammar`:
  - Extract quoted string literals (length 1..24, printable ASCII, skipping format placeholders) from comparisons/switch/case/match branches.
  - Extract regex literals/patterns hints if present.
  - Infer simple structural tokens (delimiters `{`, `}`, `[`, `]`, `:`, `,`, `=`, `;`, `<`, `>` when present in source).
  - Build a minimal BNF-like `ExtractedGrammar` with `root -> tok1 | tok2 | ...` (bounded by `max_terminals`).
- Function `render_bnf(grammar: ExtractedGrammar) -> str`:
  - Render deterministic human-readable BNF (`<nonterminal> ::= ...`).

## Verification
- `ruff check src/fuzzer_llm/ingestion/grammar_extractor.py`
