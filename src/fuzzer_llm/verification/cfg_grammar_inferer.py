"""Corpus-to-CFG structural grammar inferer for the Wave O M598 fuzzer."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

_MAX_SEED_BYTES = 4096
_MAX_SEEDS = 256

_TOKEN_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:@+%/,;=()[]{}$#*!?\\'"
)


@dataclass(frozen=True)
class InferredGrammar:
    """A structural context-free grammar inferred from a corpus of seeds."""

    format_family: str
    start_symbol: str
    productions: dict[str, list[str]] = field(default_factory=dict)
    source_seed_count: int = 0

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly representation of the grammar."""
        return {
            "format_family": self.format_family,
            "start_symbol": self.start_symbol,
            "productions": dict(self.productions),
            "source_seed_count": self.source_seed_count,
        }


def _safe_decode(value: bytes | str) -> str:
    """Decode a seed to text using replacement for undecodable bytes."""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return ""


def _normalize_start(start_symbol: str) -> str:
    """Ensure the start symbol uses angle brackets."""
    text = start_symbol.strip()
    if not text:
        return "<start>"
    if not (text.startswith("<") and text.endswith(">")):
        return f"<{text}>"
    return text


def _is_binary(text: str) -> bool:
    """Return True when non-printable characters dominate the text."""
    printable = [ch for ch in text if ch in _TOKEN_CHARS or ch.isspace()]
    if not text:
        return False
    ratio = len(printable) / len(text)
    return 1.0 - ratio > 0.30


def _tokenize(text: str) -> list[str]:
    """Split text into safe printable tokens, ignoring whitespace runs."""
    out: list[str] = []
    buffer: list[str] = []
    for ch in text:
        if ch.isspace():
            if buffer:
                out.append("".join(buffer))
                buffer = []
        elif ch in _TOKEN_CHARS:
            buffer.append(ch)
        else:
            if buffer:
                out.append("".join(buffer))
                buffer = []
    if buffer:
        out.append("".join(buffer))
    return out


def _dedupe(items: Sequence[str]) -> list[str]:
    """Return unique items while preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _is_angle_token(token: str) -> bool:
    """Return True when ``token`` looks like a ``<nonterminal>`` to the fuzzer."""
    return token.startswith("<") and token.endswith(">")


def _sanitize_token(token: str) -> str:
    """Sanitize a stray angle-bracket token so it cannot be treated as a nonterminal."""
    stripped = token.strip("<>")
    return stripped or "tok"


def _sanitize_productions(productions: dict[str, list[str]]) -> dict[str, list[str]]:
    """Ensure no terminal alternative ever looks like an undefined nonterminal."""
    defined = set(productions.keys())
    sanitized: dict[str, list[str]] = {}
    for lhs, alts in productions.items():
        new_alts: list[str] = []
        for alt in alts:
            if alt == "":
                new_alts.append("")
                continue
            parts = alt.split()
            fixed_parts = [
                tok
                if not (_is_angle_token(tok) and tok not in defined)
                else _sanitize_token(tok)
                for tok in parts
            ]
            new_alts.append(" ".join(fixed_parts))
        sanitized[lhs] = new_alts
    return sanitized


def _infer_from_json(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer a JSON-oriented grammar from corpus seeds."""
    keys: list[str] = []
    value_tokens: list[str] = []
    for text in seeds:
        stripped = text.strip()
        if not stripped or stripped[0] not in "{[":
            continue
        for token in _tokenize(stripped):
            if token.startswith('"') and token.endswith('"') and len(token) >= 2:
                key = token[1:-1]
                if key and key not in keys:
                    keys.append(key)
            elif token not in "{[}]":
                value_tokens.append(token)
    key_alts = _dedupe(keys) or ["key"]
    val_alts = _dedupe(value_tokens) or ["\"str\"", "123", "true", "null"]
    productions: dict[str, list[str]] = {
        "<start>": ["<obj>"],
        "<obj>": ["{}"],
        "<key>": [f'"{k}"' for k in key_alts],
        "<val>": val_alts,
    }
    if key_alts:
        productions["<obj>"] = ["{<entries>}", "{}"]
        productions["<entries>"] = [
            f'"{k}" : <val>' for k in key_alts
        ]
    return "json", productions


def _infer_from_http(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer an HTTP request grammar from corpus seeds."""
    methods: list[str] = []
    paths: list[str] = []
    versions: list[str] = []
    for text in seeds:
        parts = text.split()
        if not parts:
            continue
        head = parts[0]
        if head.isupper() and len(head) <= 8 and head not in methods:
            methods.append(head)
        for token in parts:
            if token.startswith("/") and token not in paths:
                paths.append(token)
            if token.startswith("HTTP/") and token not in versions:
                versions.append(token)
    method_alts = _dedupe(methods) or ["GET"]
    path_alts = _dedupe(paths) or ["/"]
    version_alts = _dedupe(versions) or ["HTTP/1.1"]
    productions: dict[str, list[str]] = {
        "<start>": ["<request>"],
        "<request>": ["<method> <path> <ver>"],
        "<method>": method_alts,
        "<path>": path_alts,
        "<ver>": version_alts,
    }
    return "http", productions


def _infer_from_xml(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer an XML-ish grammar from corpus seeds."""
    tags: list[str] = []
    for text in seeds:
        for token in _tokenize(text):
            if token.startswith("<") and token.endswith(">"):
                name = token[1:-1]
                if name and name not in tags:
                    tags.append(name)
    # Ensure tag names are plain identifier terminals (no stray angle brackets).
    clean_tags = [t.strip("<>") or "root" for t in (_dedupe(tags) or ["root"])]
    tag_alts = _dedupe([t for t in clean_tags if t]) or ["root"]

    productions: dict[str, list[str]] = {
        "<start>": ["<element>"],
        "<element>": [
            "< <tagname> > <body> </ <tagname> >",
            "< <tagname> />",
        ],
        "<tagname>": tag_alts,
        "<body>": ["<tok>", "<element>", ""],
        "<tok>": ["text", "value", "123"],
    }
    return "xml", productions


def _infer_from_kv(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer a key=value / key: value grammar from corpus seeds."""
    keys: list[str] = []
    val_tokens: list[str] = []
    for text in seeds:
        for line in text.splitlines():
            if "=" in line:
                left, _, right = line.partition("=")
            elif ":" in line:
                left, _, right = line.partition(":")
            else:
                continue
            left = left.strip()
            right = right.strip()
            if left and left not in keys:
                keys.append(left)
            for token in _tokenize(right):
                if token and token not in val_tokens:
                    val_tokens.append(token)
    key_alts = _dedupe(keys) or ["key"]
    val_alts = _dedupe(val_tokens) or ["value", "123", "true"]
    productions: dict[str, list[str]] = {
        "<start>": ["<pairs>"],
        "<pairs>": ["<pair>", "<pairs> <pair>", ""],
        "<pair>": ["<key> = <val>", "<key> : <val>"],
        "<key>": key_alts,
        "<val>": val_alts,
    }
    return "kv", productions


def _infer_from_delimited(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer a delimited-row grammar from corpus seeds."""
    separators = [sep for sep in [",", ";", "\t"] if any(sep in s for s in seeds)]
    sep_alts = separators or [","]
    cell_tokens: list[str] = []
    for text in seeds:
        for token in _tokenize(text):
            if token not in ",;:\t" and token not in cell_tokens:
                cell_tokens.append(token)
    cell_alts = _dedupe(cell_tokens) or ["cell", "123"]
    productions: dict[str, list[str]] = {
        "<start>": ["<rows>"],
        "<rows>": ["<row>", "<rows> <row>", ""],
        "<row>": [f"<cell> {sep} <cell>" for sep in sep_alts],
        "<cell>": cell_alts,
    }
    return "delimited", productions


def _infer_from_binary(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer a hex-token grammar from binary corpus seeds."""
    tokens: list[str] = []
    for text in seeds:
        for token in _tokenize(text):
            if token and token not in tokens:
                tokens.append(token)
    tok_alts = _dedupe(tokens) or ["00", "ff", "41", "7e"]
    productions: dict[str, list[str]] = {
        "<start>": ["<chunk>"],
        "<chunk>": ["<tok>", "<chunk> <tok>"],
        "<tok>": tok_alts,
    }
    return "binary_hex", productions


def _infer_from_tokens(seeds: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Infer a plain whitespace-token grammar from corpus seeds."""
    tokens: list[str] = []
    for text in seeds:
        for token in _tokenize(text):
            if token and token not in tokens:
                tokens.append(token)
    tok_alts = _dedupe(tokens) or ["0", "A", "true"]
    productions: dict[str, list[str]] = {
        "<start>": ["<tok>"],
        "<tok>": tok_alts,
    }
    return "tokens", productions


def _infer_from_seeds(seeds: list[str]) -> InferredGrammar:
    """Detect the dominant corpus family and build a matching grammar."""
    if not seeds:
        start = "<start>"
        productions: dict[str, list[str]] = {
            "<start>": ["<tok>"],
            "<tok>": ["0", "A", "true"],
        }
        return InferredGrammar(
            format_family="tokens",
            start_symbol=start,
            productions=productions,
            source_seed_count=0,
        )

    json_like = sum(1 for s in seeds if s.strip()[:1] in "{[")
    http_like = sum(
        1
        for s in seeds
        if s.split() and s.split()[0].isupper() and len(s.split()[0]) <= 8
    )
    xml_like = sum(1 for s in seeds if "<" in s and ">" in s)
    kv_like = sum(1 for s in seeds if "=" in s or ":" in s)
    delim_like = sum(1 for s in seeds if any(c in s for c in [",", ";", "\t"]))
    binary_like = sum(1 for s in seeds if _is_binary(s))

    families = [
        ("json", json_like),
        ("http", http_like),
        ("xml", xml_like),
        ("kv", kv_like),
        ("delimited", delim_like),
        ("binary_hex", binary_like),
    ]
    families.sort(key=lambda item: item[1], reverse=True)
    for family, score in families:
        if score > 0:
            return InferredGrammar(
                format_family=family,
                start_symbol="<start>",
                productions=_build_family(family, seeds),
                source_seed_count=len(seeds),
            )
    return InferredGrammar(
        format_family="tokens",
        start_symbol="<start>",
        productions=_infer_from_tokens(seeds)[1],
        source_seed_count=len(seeds),
    )


def _build_family(family: str, seeds: list[str]) -> dict[str, list[str]]:
    """Dispatch to the per-family grammar builder."""
    builders = {
        "json": _infer_from_json,
        "http": _infer_from_http,
        "xml": _infer_from_xml,
        "kv": _infer_from_kv,
        "delimited": _infer_from_delimited,
        "binary_hex": _infer_from_binary,
    }
    return builders[family](seeds)[1]


def infer_cfg_grammar(
    seeds: Sequence[bytes | str],
    *,
    start_symbol: str = "<start>",
    max_alts: int = 12,
) -> InferredGrammar:
    """Infer a structural CFG from a collection of corpus seeds."""
    if not isinstance(start_symbol, str) or not start_symbol.strip():
        start_symbol = "<start>"
    start = _normalize_start(start_symbol)

    cleaned: list[str] = []
    for seed in seeds:
        if not isinstance(seed, (bytes, str)):
            continue
        text = _safe_decode(seed)
        if len(text) > _MAX_SEED_BYTES:
            text = text[:_MAX_SEED_BYTES]
        if text.strip():
            cleaned.append(text)
        if len(cleaned) >= _MAX_SEEDS:
            break

    grammar = _infer_from_seeds(cleaned)

    productions = _sanitize_productions(grammar.productions)

    if grammar.start_symbol != start:
        # Preserve the caller-provided start symbol, aliasing its body to the
        # inferred start symbol so the grammar stays reachable.
        if start not in productions:
            productions[start] = [grammar.start_symbol]
        grammar = InferredGrammar(
            format_family=grammar.format_family,
            start_symbol=start,
            productions=productions,
            source_seed_count=grammar.source_seed_count,
        )
    else:
        grammar = InferredGrammar(
            format_family=grammar.format_family,
            start_symbol=grammar.start_symbol,
            productions=productions,
            source_seed_count=grammar.source_seed_count,
        )
    return grammar


def infer_cfg_grammar_from_dir(
    corpus_dir: Path,
    *,
    max_seeds: int = 128,
    max_alts: int = 12,
) -> InferredGrammar:
    """Read up to ``max_seeds`` files from ``corpus_dir`` and infer a grammar."""
    seeds: list[str] = []
    if not isinstance(corpus_dir, Path):
        return infer_cfg_grammar([], max_alts=max_alts)
    if not corpus_dir.is_dir():
        return infer_cfg_grammar([], max_alts=max_alts)
    for path in sorted(corpus_dir.iterdir()):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > _MAX_SEED_BYTES:
            data = data[:_MAX_SEED_BYTES]
        text = _safe_decode(data)
        if text.strip():
            seeds.append(text)
        if len(seeds) >= max_seeds:
            break
    return infer_cfg_grammar(seeds, max_alts=max_alts)