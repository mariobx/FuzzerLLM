"""Deterministic AST/source dictionary token miner for fuzz.dict."""

from __future__ import annotations

import re
from typing import Any

_NOISE_WORDS = frozenset({
    "", "utf-8", "utf8", "ascii", "latin-1", "none", "null", "true",
    "false", "ok", "error", "err", "warning", "info", "debug", "return",
    "data", "size", "main", "self", "this",
})


def _is_useful_token(tok: str) -> bool:
    if not (2 <= len(tok) <= 32):
        return False

    # Check printable ASCII (32 <= ord(c) < 127)
    if not all(32 <= ord(c) < 127 for c in tok):
        return False

    if tok.isspace():
        return False

    # Special magic/operator tokens (2-4 chars)
    magic_tokens = {"{}", "[]", "://", "==", "!=", "\\n", "\\r", "\\t"}
    if tok in magic_tokens:
        return True

    # Check if it is purely digits
    if tok.isdigit():
        return False

    # Noise word check (case-insensitive)
    return tok.lower() not in _NOISE_WORDS


def mine_dict_tokens(symbol: Any, helper_context: str = "", *, max_tokens: int = 40) -> list[str]:
    source = str(getattr(symbol, "source_code", "") or "") + "\n" + (helper_context or "")

    candidates = []

    # 1. Python/Rust byte literals
    # b"([^"\\]{2,24})" and b'([^'\\]{2,24})'
    byte_patterns = [r"b\"([^\"\\]{2,24})\"", r"b'([^'\\]{2,24})'"]
    for pattern in byte_patterns:
        candidates.extend(re.findall(pattern, source))

    # 2 & 3. Double and Single-quoted string literals
    # Skip long prose containing 3+ spaces
    def is_prose(s: str) -> bool:
        return s.count(" ") >= 3

    double_quote_pattern = r"\"((?:\\.|[^\"\\]){2,24})\""
    for match in re.findall(double_quote_pattern, source):
        if not is_prose(match):
            candidates.append(match)

    single_quote_pattern = r"'((?:\\.|[^'\\]){2,24})'"
    for match in re.findall(single_quote_pattern, source):
        if not is_prose(match):
            candidates.append(match)

    # 4. C/Go/Rust hex magic constants: 0x[0-9A-Fa-f]{4,8}
    candidates.extend(re.findall(r"0x[0-9A-Fa-f]{4,8}", source))

    # 5. Comparison/Prefix RHS literals
    # ==, !=, ===, !==, startsWith(, startswith(, HasPrefix(, contains(, Contains(
    rhs_pattern = r"(?:==|!=|===|!==|startsWith\(|startswith\(|HasPrefix\(|contains\(|Contains\()\s*['\"]([^'\"]+)['\"]"
    candidates.extend(re.findall(rhs_pattern, source))

    # Deduplicate preserving order
    seen = set()
    unique_candidates = []
    for c in candidates:
        if c not in seen:
            unique_candidates.append(c)
            seen.add(c)

    # Filter and return
    results = []
    for c in unique_candidates:
        if _is_useful_token(c):
            results.append(c)
            if len(results) >= max_tokens:
                break

    return results


def merge_dict_tokens(llm_tokens: list[str], mined_tokens: list[str], *, max_total: int = 64) -> list[str]:
    seen = set()
    merged = []

    for tok in llm_tokens:
        if tok and tok not in seen:
            merged.append(tok)
            seen.add(tok)
            if len(merged) >= max_total:
                return merged

    for tok in mined_tokens:
        if tok and tok not in seen:
            merged.append(tok)
            seen.add(tok)
            if len(merged) >= max_total:
                break

    return merged
