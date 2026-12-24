# M131: Wire Grammar Extractor, Structured Dict & Bypass Hints

## Goal
Create `src/fuzzer_llm/ingestion/target_intel.py` — a tiny, pure-Python 0-token enrichment module that runs `extract_grammar_from_source`, `build_structured_dict`, and `analyze_bypass_hints` for any target symbol and formats a compact prompt hint block + extra `fuzz.dict` tokens.

## Exact File to Create
`src/fuzzer_llm/ingestion/target_intel.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field

from fuzzer_llm.ingestion.bypass_hints import BypassHint, analyze_bypass_hints, format_bypass_hints
from fuzzer_llm.ingestion.grammar_dict import build_structured_dict
from fuzzer_llm.ingestion.grammar_extractor import ExtractedGrammar, extract_grammar_from_source, render_bnf


@dataclass(frozen=True)
class TargetIntel:
    grammar: ExtractedGrammar
    bnf_preview: str
    dict_lines: list[str] = field(default_factory=list)
    dict_tokens: list[str] = field(default_factory=list)
    bypass_hints: list[BypassHint] = field(default_factory=list)
    prompt_block: str = ""


def collect_target_intel(
    source_code: str,
    *,
    language: str,
    target_id: str,
    max_terminals: int = 48,
) -> TargetIntel:
    ...
```
- `bnf_preview`: first 8 lines of `render_bnf(grammar)`, capped at 400 chars.
- `dict_tokens`: raw `grammar.terminals` (deduped, printable, length 1..24).
- `dict_lines`: output of `build_structured_dict(grammar, max_entries=64)`.
- `prompt_block`: concise Markdown bullets combining `format_bypass_hints(bypass_hints)` + `bnf_preview` (capped at 900 chars). Empty string if nothing extracted.
- **Zero execution, zero network, strict Ruff `E,F,I,UP,B,SIM`.**
