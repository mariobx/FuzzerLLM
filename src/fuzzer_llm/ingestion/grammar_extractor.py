from __future__ import annotations

import re

from pydantic import BaseModel, Field

__all__ = [
    "ExtractedGrammar",
    "GrammarRule",
    "extract_grammar_from_source",
    "render_bnf",
]

_STRING_RE = re.compile(r"""(?s)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""")
_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]+$")
_SKIP_RE = re.compile(r"%[sd]|\{0\}")

_STRUCTURAL = ["{", "}", "[", "]", ":", ",", "=", ";", "<", ">"]


class GrammarRule(BaseModel):
    nonterminal: str
    productions: list[list[str]]


class ExtractedGrammar(BaseModel):
    language: str
    target_id: str
    start_symbol: str = "root"
    terminals: list[str] = Field(default_factory=list)
    rules: list[GrammarRule] = Field(default_factory=list)


def extract_grammar_from_source(
    source_code: str,
    *,
    language: str = "unknown",
    target_id: str = "target",
    max_terminals: int = 64,
) -> ExtractedGrammar:
    terminals: list[str] = []
    seen: set[str] = set()

    def add(tok: str) -> None:
        if tok not in seen:
            seen.add(tok)
            terminals.append(tok)

    for match in _STRING_RE.findall(source_code):
        literal = match[1:-1]
        if not (1 <= len(literal) <= 24) or not _PRINTABLE_RE.match(literal):
            continue
        if _SKIP_RE.search(literal):
            continue
        add(literal)

    for tok in _STRUCTURAL:
        if tok in source_code:
            add(tok)

    terminals = terminals[:max_terminals]
    rules = [GrammarRule(nonterminal="root", productions=[[t] for t in terminals])] if terminals else []
    return ExtractedGrammar(
        language=language, target_id=target_id, terminals=terminals, rules=rules
    )


def render_bnf(grammar: ExtractedGrammar) -> str:
    lines: list[str] = []
    for rule in grammar.rules:
        alts = []
        for prod in rule.productions:
            escaped_parts = [
                '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'
                for t in prod
            ]
            alts.append(" ".join(escaped_parts))
        if alts:
            lines.append(f"<{rule.nonterminal}>::= " + " | ".join(alts))
    return "\n".join(lines)
