from __future__ import annotations

from pathlib import Path

from fuzzer_llm.ingestion.grammar_extractor import ExtractedGrammar

MAX_TOKEN_LENGTH = 48

__all__ = ["build_structured_dict", "write_structured_dict"]


def _escape_token(tok: str) -> str:
    escaped: list[str] = []
    for c in tok:
        code = ord(c)
        if c == "\\":
            escaped.append("\\\\")
        elif c == '"':
            escaped.append('\\"')
        elif code < 32 or code > 126:
            escaped.append(f"\\x{code:02X}")
        else:
            escaped.append(c)
    return "".join(escaped)


def build_structured_dict(
    grammar: ExtractedGrammar,
    extra_tokens: list[str] | None = None,
    *,
    max_entries: int = 128,
) -> list[str]:
    combined = list(grammar.terminals) + list(extra_tokens or [])
    seen: set[str] = set()
    deduped: list[str] = []
    for tok in combined:
        if not tok or len(tok) > MAX_TOKEN_LENGTH:
            continue
        if tok in seen:
            continue
        seen.add(tok)
        deduped.append(tok)

    tokens = deduped[:max_entries]
    return [f'kw_{i}="{_escape_token(tok)}"' for i, tok in enumerate(tokens)]


def write_structured_dict(lines: list[str], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return out_path
