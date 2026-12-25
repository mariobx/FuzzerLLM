import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DictOptimizeReport:
    tokens_in: int
    tokens_out: int
    duplicates_removed: int
    invalid_removed: int
    tokens: list[bytes]
    rendered_dict: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Encode bytes to hex strings to ensure JSON serializability
        data["tokens"] = [t.hex() for t in self.tokens]
        return data

    def to_markdown(self) -> str:
        return (
            f"### Fuzz Dictionary Optimization Report\n"
            f"- **Tokens In:** {self.tokens_in}\n"
            f"- **Tokens Out:** {self.tokens_out}\n"
            f"- **Duplicates Removed:** {self.duplicates_removed}\n"
            f"- **Invalid Lines Removed:** {self.invalid_removed}\n"
        )


def parse_fuzz_dict(text: str) -> tuple[list[bytes], int]:
    """Parses libFuzzer/AFL++ dict files with unescaping support."""
    tokens: list[bytes] = []
    invalid_count = 0
    # Regex for: "token", kw="token", or kw: "token"
    pattern = re.compile(r'^(?:[a-zA-Z0-9_]+[:=]\s*)?"([^"\\]*(?:\\.[^"\\]*)*)"\s*$')

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        match = pattern.match(line)
        if match:
            try:
                raw_str = match.group(1)
                out = bytearray()
                i = 0
                while i < len(raw_str):
                    if raw_str[i] == "\\" and i + 1 < len(raw_str):
                        next_char = raw_str[i + 1]
                        if next_char == "x" and i + 3 < len(raw_str):
                            # Handle \xHH
                            hex_val = raw_str[i + 2 : i + 4]
                            out.append(int(hex_val, 16))
                            i += 4
                        elif next_char == "\\":
                            out.append(0x5c)
                            i += 2
                        elif next_char == '"':
                            out.append(0x22)
                            i += 2
                        elif next_char == "n":
                            out.append(0x0a)
                            i += 2
                        elif next_char == "r":
                            out.append(0x0d)
                            i += 2
                        elif next_char == "t":
                            out.append(0x09)
                            i += 2
                        else:
                            # Fallback for unknown escapes: treat as literal char
                            out.extend(next_char.encode("utf-8"))
                            i += 2
                    else:
                        # Ordinary char
                        out.extend(raw_str[i].encode("utf-8"))
                        i += 1
                tokens.append(bytes(out))
            except (ValueError, IndexError):
                invalid_count += 1
        else:
            invalid_count += 1
    return tokens, invalid_count


def escape_dict_token(token: bytes) -> str:
    """Escapes bytes to libFuzzer double-quoted literal syntax."""
    res = []
    for b in token:
        char = bytes([b])
        if char == b"\\":
            res.append(r"\\")
        elif char == b'"':
            res.append(r'\"')
        elif char == b"\n":
            res.append(r"\n")
        elif char == b"\r":
            res.append(r"\r")
        elif char == b"\t":
            res.append(r"\t")
        elif 32 <= b <= 126:
            res.append(char.decode("ascii"))
        else:
            res.append(f"\\x{b:02x}")
    return f'"{ "".join(res) }"'


def optimize_fuzz_dict(
    sources: list[str],
    *,
    min_len: int = 1,
    max_len: int = 64,
    max_tokens: int = 256
) -> DictOptimizeReport:
    """Deduplicates, filters, scores, and caps tokens."""
    all_raw_tokens: list[bytes] = []
    total_invalid = 0

    for src in sources:
        parsed, invalid = parse_fuzz_dict(src)
        all_raw_tokens.extend(parsed)
        total_invalid += invalid

    tokens_in = len(all_raw_tokens)

    # Deduplicate
    unique_tokens = list(dict.fromkeys(all_raw_tokens))
    duplicates_removed = tokens_in - len(unique_tokens)

    # Filter by length
    filtered = [t for t in unique_tokens if min_len <= len(t) <= max_len]
    invalid_removed = duplicates_removed + (len(unique_tokens) - len(filtered))

    # Scoring: Prefer 2-16 byte tokens (common for magic/headers)
    def score_token(t: bytes) -> float:
        return 100.0 if 2 <= len(t) <= 16 else 10.0

    filtered.sort(key=score_token, reverse=True)
    final_tokens = filtered[:max_tokens]

    # Render canonical format
    lines = []
    for i, tok in enumerate(final_tokens):
        lines.append(f"tok_{i:03d}={escape_dict_token(tok)}")

    rendered = "\n".join(lines)

    return DictOptimizeReport(
        tokens_in=tokens_in,
        tokens_out=len(final_tokens),
        duplicates_removed=duplicates_removed,
        invalid_removed=invalid_removed,
        tokens=final_tokens,
        rendered_dict=rendered
    )


def merge_dict_files(
    paths: list[Path],
    out_path: Path,
    *,
    max_tokens: int = 256
) -> DictOptimizeReport:
    """Reads multiple files and writes a single optimized dictionary."""
    contents = []
    for p in paths:
        if p.exists():
            contents.append(p.read_text(encoding="utf-8"))

    report = optimize_fuzz_dict(contents, max_tokens=max_tokens)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.rendered_dict, encoding="utf-8")

    return report
