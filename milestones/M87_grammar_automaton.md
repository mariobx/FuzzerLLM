# M87 — Grammar Automaton JSON Exporter (`src/fuzzer_llm/export/grammar_automaton.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/export/grammar_automaton.py`

## Exact Spec
Pure-Python exporter producing a Gramatron-style deterministic JSON automaton from `ExtractedGrammar`.
- Function `build_grammar_automaton(grammar: ExtractedGrammar) -> dict[str, Any]`:
  - Keys: `format` (`"gramatron-lite-v1"`), `start_state` (`0`), `states` (list of ints), `final_states` (list of ints), `transitions` (list of `{"from": int, "symbol": str, "to": int}`).
  - Build deterministically from `grammar.rules` and `grammar.terminals`; always include at least start state `0` and accepting state `1`.
- Function `write_grammar_automaton(grammar: ExtractedGrammar, out_path: Path) -> Path`:
  - Write sorted pretty JSON to `out_path` (creating parent dirs).

## Verification
- `ruff check src/fuzzer_llm/export/grammar_automaton.py`
