from __future__ import annotations

from dataclasses import dataclass, field

from fuzzer_llm.ingestion.bypass_hints import (
    BypassHint,
    analyze_bypass_hints,
    format_bypass_hints,
)
from fuzzer_llm.ingestion.grammar_dict import build_structured_dict
from fuzzer_llm.ingestion.grammar_extractor import (
    ExtractedGrammar,
    extract_grammar_from_source,
    render_bnf,
)

__all__ = ["TargetIntel", "collect_target_intel"]

_MAX_DICT_TOKEN_LENGTH = 24
_MAX_DICT_TOKENS = 64
_MAX_BNF_PREVIEW_LINES = 8
_MAX_BNF_PREVIEW_CHARS = 400
_MAX_PROMPT_BLOCK_CHARS = 900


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
    grammar = extract_grammar_from_source(
        source_code,
        language=language,
        target_id=target_id,
        max_terminals=max_terminals,
    )
    bnf_preview = render_bnf(grammar)
    bnf_lines = bnf_preview.splitlines()
    bnf_preview = "\n".join(bnf_lines[:_MAX_BNF_PREVIEW_LINES])
    if len(bnf_preview) > _MAX_BNF_PREVIEW_CHARS:
        bnf_preview = bnf_preview[:_MAX_BNF_PREVIEW_CHARS]

    dict_tokens: list[str] = []
    seen_tokens: set[str] = set()
    for token in grammar.terminals:
        if not token or len(token) > _MAX_DICT_TOKEN_LENGTH:
            continue
        if token in seen_tokens:
            continue
        seen_tokens.add(token)
        dict_tokens.append(token)
    dict_tokens = dict_tokens[:_MAX_DICT_TOKENS]

    dict_lines = build_structured_dict(grammar, dict_tokens, max_entries=_MAX_DICT_TOKENS)

    bypass_hints = analyze_bypass_hints(source_code)

    prompt_block = ""
    if grammar.terminals or bnf_preview or bypass_hints:
        bullets: list[str] = []
        formatted_hints = format_bypass_hints(bypass_hints)
        if formatted_hints:
            bullets.append(formatted_hints)
        if bnf_preview:
            bullets.append(bnf_preview)
        candidate = "\n".join(bullets)
        if len(candidate) > _MAX_PROMPT_BLOCK_CHARS:
            candidate = candidate[:_MAX_PROMPT_BLOCK_CHARS]
        prompt_block = candidate

    return TargetIntel(
        grammar=grammar,
        bnf_preview=bnf_preview,
        dict_lines=dict_lines,
        dict_tokens=dict_tokens,
        bypass_hints=bypass_hints,
        prompt_block=prompt_block,
    )
