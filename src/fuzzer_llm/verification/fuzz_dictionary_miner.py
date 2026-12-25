"""
M340: Static Source Magic-Constant & Token Dictionary Miner.
Extracts high-entropy constants and literals from source code to generate
libFuzzer/AFL++ compatible .dict files.
"""

import binascii
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

# Constants for ReDoS prevention and safety
MAX_LINE_LENGTH: Final[int] = 2048
HEX_PATTERN: Final[str] = r"0x[0-9a-fA-F]{4,16}"
# Non-backtracking patterns for string literals
STRING_LITERAL_PATTERN: Final[str] = r"(['\"])(?:(?!\1).|\\.)*\1"
# Comparison function patterns
COMPARISON_PATTERN: Final[str] = r"(?:memcmp|strncmp|strcmp|startswith|b\s*['\"])(?:\s*\(|['\"])"


@dataclass(frozen=True)
class MinedToken:
    """A single extracted token for the fuzzer dictionary."""
    raw_bytes: bytes
    escaped_dict_line: str
    source_kind: Literal["string_literal", "hex_magic", "comparison_operand"]
    frequency: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "hex": binascii.hexlify(self.raw_bytes).decode("ascii"),
            "escaped_dict_line": self.escaped_dict_line,
            "source_kind": self.source_kind,
            "frequency": self.frequency,
        }


@dataclass(frozen=True)
class DictionaryMiningReport:
    """Summary report of the mining process."""
    files_scanned: int
    total_candidates: int
    unique_tokens: int
    tokens: list[MinedToken]
    dict_content: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "total_candidates": self.total_candidates,
            "unique_tokens": self.unique_tokens,
            "tokens": [t.to_dict() for t in self.tokens],
            "dict_content": self.dict_content,
        }

    def to_markdown(self) -> str:
        md = [
            "# Dictionary Mining Report",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Candidates Found:** {self.total_candidates}",
            f"- **Unique Tokens:** {self.unique_tokens}",
            "",
            "| Frequency | Length | Kind | Hex |",
            "|---:|---:|:---|:---|",
        ]
        for t in self.tokens[:50]:  # Limit preview
            md.append(
                f"| {t.frequency} | {len(t.raw_bytes)} | {t.source_kind} | "
                f"`{binascii.hexlify(t.raw_bytes).decode()[:16]}` |"
            )
        if len(self.tokens) > 50:
            md.append(f"\n*... and {len(self.tokens) - 50} more tokens.*")
        return "\n".join(md)


def _escape_for_dict(data: bytes) -> str:
    """
    Escapes bytes for libFuzzer/AFL++ dictionary format.
    Format: "escaped_string"
    Non-printables must be \\xHH. Backslashes and quotes must be escaped.
    """
    res = []
    for b in data:
        if b == ord("\\"):
            res.append("\\\\")
        elif b == ord("\""):
            res.append("\\\"")
        elif b == ord("'"):
            res.append("\\'")
        elif 32 <= b <= 126:
            res.append(chr(b))
        else:
            res.append(f"\\x{b:02x}")
    return f'"{ "".join(res) }"'


def mine_dictionary_from_source(
    source_text: str,
    *,
    max_tokens: int = 128,
    min_len: int = 2,
    max_len: int = 64,
) -> DictionaryMiningReport:
    """
    Scans source text for magic constants and literals.
    """
    token_counts: Counter[bytes] = Counter()
    token_kinds: dict[bytes, Literal["string_literal", "hex_magic", "comparison_operand"]] = {}
    total_candidates = 0

    re_str = re.compile(STRING_LITERAL_PATTERN)
    re_hex = re.compile(HEX_PATTERN)
    re_comp = re.compile(COMPARISON_PATTERN)

    lines = source_text.splitlines()
    for line in lines:
        safe_line = line[:MAX_LINE_LENGTH]

        # 1. Extract Hex Magic Constants
        for match in re_hex.finditer(safe_line):
            total_candidates += 1
            hex_str = match.group(0)[2:]
            try:
                val = int(hex_str, 16)
                byte_len = (len(hex_str) + 1) // 2
                raw_be = val.to_bytes(byte_len, "big")
                raw_le = val.to_bytes(byte_len, "little")

                for b_val in (raw_be, raw_le):
                    if min_len <= len(b_val) <= max_len:
                        token_counts[b_val] += 1
                        token_kinds[b_val] = "hex_magic"
            except (ValueError, OverflowError):
                continue

        # 2. Extract String Literals
        for match in re_str.finditer(safe_line):
            total_candidates += 1
            s = match.group(0)
            content = s[1:-1]
            try:
                raw_b = content.encode("latin-1")
                if (min_len <= len(raw_b) <= max_len and not raw_b.isspace() and
                        not (content.startswith("#include") or content.startswith("/"))):
                    token_counts[raw_b] += 1
                    token_kinds[raw_b] = "string_literal"
            except UnicodeEncodeError:
                continue

        # 3. Comparison Operands
        if re_comp.search(safe_line):
            for match in re_str.finditer(safe_line):
                content = match.group(0)[1:-1]
                try:
                    raw_b = content.encode("latin-1")
                    if min_len <= len(raw_b) <= max_len:
                        token_counts[raw_b] += 1
                        token_kinds[raw_b] = "comparison_operand"
                except UnicodeEncodeError:
                    continue

    sorted_tokens = sorted(
        token_counts.items(),
        key=lambda x: (-x[1], -len(x[0])),
    )[:max_tokens]

    final_tokens: list[MinedToken] = []
    dict_lines = []
    for b_val, count in sorted_tokens:
        escaped = _escape_for_dict(b_val)
        final_tokens.append(
            MinedToken(
                raw_bytes=b_val,
                escaped_dict_line=escaped,
                source_kind=token_kinds[b_val],
                frequency=count,
            )
        )
        dict_lines.append(escaped)

    return DictionaryMiningReport(
        files_scanned=1,
        total_candidates=total_candidates,
        unique_tokens=len(token_counts),
        tokens=final_tokens,
        dict_content="\n".join(dict_lines),
    )


def mine_dictionary_from_directory(
    root_dir: Path,
    *,
    max_files: int = 200,
    max_tokens: int = 256,
) -> DictionaryMiningReport:
    """
    Walks directory and aggregates tokens from supported source files.
    """
    extensions = {".c", ".h", ".cpp", ".cc", ".rs", ".go", ".py"}
    ignored_dirs = {".git", ".venv", "target", "node_modules"}

    all_token_counts: Counter[bytes] = Counter()
    all_token_kinds: dict[bytes, Literal["string_literal", "hex_magic", "comparison_operand"]] = {}
    total_candidates = 0
    files_scanned = 0

    re_str = re.compile(STRING_LITERAL_PATTERN)
    re_hex = re.compile(HEX_PATTERN)
    re_comp = re.compile(COMPARISON_PATTERN)

    for path in root_dir.rglob("*"):
        if files_scanned >= max_files:
            break
        if any(part in ignored_dirs for part in path.parts):
            continue
        if path.suffix not in extensions or not path.is_file():
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            files_scanned += 1

            for line in content.splitlines():
                safe_line = line[:MAX_LINE_LENGTH]

                # Hex
                for match in re_hex.finditer(safe_line):
                    total_candidates += 1
                    try:
                        hex_str = match.group(0)[2:]
                        val = int(hex_str, 16)
                        byte_len = (len(hex_str) + 1) // 2
                        for mode in ("big", "little"):
                            b_val = val.to_bytes(byte_len, mode)
                            if 2 <= len(b_val) <= 64:
                                all_token_counts[b_val] += 1
                                all_token_kinds[b_val] = "hex_magic"
                    except (ValueError, OverflowError):
                        continue

                # Strings
                for match in re_str.finditer(safe_line):
                    total_candidates += 1
                    content_str = match.group(0)[1:-1]
                    try:
                        raw_b = content_str.encode("latin-1")
                        if (2 <= len(raw_b) <= 64 and not raw_b.isspace() and
                                not (content_str.startswith("#include") or content_str.startswith("/"))):
                            all_token_counts[raw_b] += 1
                            all_token_kinds[raw_b] = "string_literal"
                    except UnicodeEncodeError:
                        continue

                # Comparisons
                if re_comp.search(safe_line):
                    for match in re_str.finditer(safe_line):
                        total_candidates += 1
                        try:
                            raw_b = match.group(0)[1:-1].encode("latin-1")
                            if 2 <= len(raw_b) <= 64:
                                all_token_counts[raw_b] += 1
                                all_token_kinds[raw_b] = "comparison_operand"
                        except UnicodeEncodeError:
                            continue

        except Exception:
            continue

    sorted_tokens = sorted(
        all_token_counts.items(),
        key=lambda x: (-x[1], -len(x[0])),
    )[:max_tokens]

    final_tokens: list[MinedToken] = []
    dict_lines = []
    for b_val, count in sorted_tokens:
        escaped = _escape_for_dict(b_val)
        final_tokens.append(
            MinedToken(
                raw_bytes=b_val,
                escaped_dict_line=escaped,
                source_kind=all_token_kinds[b_val],
                frequency=count,
            )
        )
        dict_lines.append(escaped)

    return DictionaryMiningReport(
        files_scanned=files_scanned,
        total_candidates=total_candidates,
        unique_tokens=len(all_token_counts),
        tokens=final_tokens,
        dict_content="\n".join(dict_lines),
    )


__all__ = [
    "MinedToken",
    "DictionaryMiningReport",
    "mine_dictionary_from_source",
    "mine_dictionary_from_directory",
]
