# M88 — Structured Grammar Dictionary Builder (`src/fuzzer_llm/ingestion/grammar_dict.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/ingestion/grammar_dict.py`

## Exact Spec
Pure-Python dictionary builder merging grammar terminals, delimiters, and boundary tokens into safe libFuzzer/AFL++ `.dict` format.
- Function `build_structured_dict(grammar: ExtractedGrammar, extra_tokens: list[str] | None = None, *, max_entries: int = 128) -> list[str]`:
  - Deduplicate preserving order, drop empty or overly long (`> 48` chars) tokens, escape non-printable bytes as `\xHH`, escape `\` and `"`.
  - Return libFuzzer/AFL++ dictionary lines (`kw_0="..."`, etc.).
- Function `write_structured_dict(lines: list[str], out_path: Path) -> Path`:
  - Write UTF-8 lines ending with newline.

## Verification
- `ruff check src/fuzzer_llm/ingestion/grammar_dict.py`
