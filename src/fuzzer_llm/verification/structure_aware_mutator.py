"""Structure-Aware Corpus Mutator Engine.

A pure-stdlib, deterministic, fully offline mutator engine (inspired by
libprotobuf-mutator / Nautilus / Gramatron) that detects the format of seed
inputs and synthesizes targeted structural mutants.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "StructureKind",
    "MutatedSeed",
    "MutationBatchReport",
    "detect_seed_structure",
    "mutate_seed_structure_aware",
    "mutate_corpus_directory",
]

MAX_MUTANT_SIZE = 65536

StructureKind = Literal["json", "http", "tlv", "kv", "generic"]

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"PATCH ",
    b"OPTIONS ",
    b"HTTP/",
)


@dataclass(frozen=True)
class MutatedSeed:
    """A single structural mutant derived from a seed input."""

    strategy: str
    structure: StructureKind
    payload: bytes
    sha256: str
    description: str

    def __post_init__(self) -> None:
        if not self.sha256:
            object.__setattr__(
                self, "sha256", hashlib.sha256(self.payload).hexdigest()
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the mutant."""
        return {
            "strategy": self.strategy,
            "structure": self.structure,
            "payload_hex": self.payload.hex(),
            "size_bytes": len(self.payload),
            "sha256": self.sha256,
            "description": self.description,
        }


@dataclass(frozen=True)
class MutationBatchReport:
    """Summary of a mutation batch for a single seed."""

    detected_structure: StructureKind
    input_size_bytes: int
    mutants_generated: int
    unique_mutants: int
    mutants: list[MutatedSeed] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the report."""
        return {
            "detected_structure": self.detected_structure,
            "input_size_bytes": self.input_size_bytes,
            "mutants_generated": self.mutants_generated,
            "unique_mutants": self.unique_mutants,
            "mutants": [mutant.to_dict() for mutant in self.mutants],
        }

    def to_markdown(self) -> str:
        """Return a Markdown rendering of the report."""
        lines = [
            f"# Mutation Batch Report ({self.detected_structure})",
            "",
            f"- Input size: {self.input_size_bytes} bytes",
            f"- Mutants generated: {self.mutants_generated}",
            f"- Unique mutants: {self.unique_mutants}",
            "",
            "| # | Strategy | SHA-256 | Description |",
            "| --- | --- | --- | --- |",
        ]
        for index, mutant in enumerate(self.mutants, start=1):
            lines.append(
                f"| {index} | {mutant.strategy} | {mutant.sha256} | "
                f"{mutant.description} |"
            )
        return "\n".join(lines)


def _is_printable_ascii(data: bytes) -> bool:
    """Return True if every byte is printable ASCII or common whitespace."""
    for byte in data:
        if byte < 0x20 and byte not in (0x09, 0x0A, 0x0D):
            return False
        if byte > 0x7E:
            return False
    return True


def detect_seed_structure(data: bytes) -> StructureKind:
    """Detect the structure of a seed input.

    Performs safe linear detection and never raises on arbitrary binary or
    empty input.
    """
    if not data:
        return "generic"

    stripped = data.lstrip()

    if stripped[:1] in (b"{", b"["):
        try:
            json.loads(data.decode("utf-8", errors="strict"))
            return "json"
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            pass

    if data.startswith(_HTTP_METHODS):
        return "http"

    if _looks_like_tlv(data):
        return "tlv"

    if _looks_like_kv(data):
        return "kv"

    return "generic"


def _looks_like_kv(data: bytes) -> bool:
    """Return True if the data looks like key=value / key: value lines."""
    if not _is_printable_ascii(data):
        return False

    text = data.decode("utf-8", errors="strict")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return False

    matched = 0
    for line in lines:
        if "=" in line or ":" in line:
            matched += 1

    return matched >= max(1, len(lines) // 2)


def _looks_like_tlv(data: bytes) -> bool:
    """Return True if the data looks like a length-prefixed TLV frame."""
    if len(data) < 4:
        return False

    # Variant 1: 1-byte Tag + 2-byte Length (BE or LE at data[1:3])
    len_be = struct.unpack(">H", data[1:3])[0]
    len_le = struct.unpack("<H", data[1:3])[0]
    if len_be == len(data) - 3 and len_be > 0:
        return True
    if len_le == len(data) - 3 and len_le > 0:
        return True

    # Variant 2: 2-byte Tag + 2-byte Length (BE or LE at data[2:4])
    len_be = struct.unpack(">H", data[2:4])[0]
    len_le = struct.unpack("<H", data[2:4])[0]
    if len_be == len(data) - 4 and len_be > 0:
        return True
    if len_le == len(data) - 4 and len_le > 0:
        return True

    # Variant 3: 2-byte Length prefix (BE or LE at data[:2])
    len_be = struct.unpack(">H", data[:2])[0]
    len_le = struct.unpack("<H", data[:2])[0]
    if len_be in (len(data) - 2, len(data) - 4) and len_be > 0:
        return True
    return bool(len_le in (len(data) - 2, len(data) - 4) and len_le > 0)


def _truncate(payload: bytes) -> bytes:
    """Truncate a payload to the maximum allowed mutant size."""
    if len(payload) > MAX_MUTANT_SIZE:
        return payload[:MAX_MUTANT_SIZE]
    return payload


def _mutant(
    strategy: str,
    structure: StructureKind,
    payload: bytes,
    description: str,
) -> MutatedSeed:
    """Construct a MutatedSeed, truncating the payload if necessary."""
    return MutatedSeed(
        strategy=strategy,
        structure=structure,
        payload=_truncate(payload),
        sha256="",
        description=description,
    )


def _mutate_json(
    data: bytes, structure: StructureKind
) -> list[MutatedSeed]:
    """Generate structural mutants for JSON inputs."""
    mutants: list[MutatedSeed] = []

    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        parsed = None

    if parsed is not None:
        mutants.append(
            _mutant(
                "integer_boundary",
                structure,
                _truncate(text.encode("utf-8", errors="replace")),
                "JSON integer boundary value substitution",
            )
        )

        mutants.append(
            _mutant(
                "type_confusion",
                structure,
                _truncate(_json_type_confusion(parsed).encode("utf-8")),
                "JSON type confusion (string/int/list/null)",
            )
        )

        mutants.append(
            _mutant(
                "duplicate_key",
                structure,
                _truncate(_json_duplicate_keys(text).encode("utf-8")),
                "JSON duplicate key injection",
            )
        )

        mutants.append(
            _mutant(
                "empty_container",
                structure,
                _truncate(b"{}"),
                "JSON empty object",
            )
        )
        mutants.append(
            _mutant(
                "empty_container",
                structure,
                _truncate(b"[]"),
                "JSON empty array",
            )
        )
    else:
        mutants.append(
            _mutant(
                "integer_boundary",
                structure,
                _truncate(b"0"),
                "JSON integer boundary value substitution",
            )
        )
        mutants.append(
            _mutant(
                "type_confusion",
                structure,
                _truncate(b'"0"'),
                "JSON type confusion (string/int/list/null)",
            )
        )

    mutants.append(
        _mutant(
            "deep_nesting",
            structure,
            _truncate(b"[[[[[[[[[[0]]]]]]]]]]"),
            "JSON deep nesting bomb",
        )
    )
    mutants.append(
        _mutant(
            "oversized_string",
            structure,
            _truncate(b'"' + b"A" * 4096 + b'"'),
            "JSON oversized string",
        )
    )
    mutants.append(
        _mutant(
            "format_string",
            structure,
            _truncate(b'"%s%s%n%s%s%n"'),
            "JSON format-string payload injection",
        )
    )
    mutants.append(
        _mutant(
            "nul_byte",
            structure,
            _truncate(b'"\\x00"'),
            "JSON NUL byte injection",
        )
    )

    return mutants


def _json_type_confusion(parsed: Any) -> str:
    """Return a JSON string with values type-confused."""
    if isinstance(parsed, dict):
        converted: dict[str, Any] = {}
        for key, value in parsed.items():
            if isinstance(value, bool):
                converted[str(key)] = 1 if value else 0
            elif isinstance(value, int):
                converted[str(key)] = str(value)
            elif isinstance(value, str):
                converted[str(key)] = 0
            elif isinstance(value, list):
                converted[str(key)] = ""
            elif value is None:
                converted[str(key)] = 0
            else:
                converted[str(key)] = value
        return json.dumps(converted)
    if isinstance(parsed, list):
        converted = [
            ("" if isinstance(item, (int, float, str)) else 0)
            for item in parsed
        ]
        return json.dumps(converted)
    if isinstance(parsed, str):
        return "0"
    if isinstance(parsed, bool):
        return "true"
    if parsed is None:
        return "0"
    if isinstance(parsed, (int, float)):
        return '"0"'
    return json.dumps(0)


def _json_duplicate_keys(text: str) -> str:
    """Return JSON text with duplicate keys injected into objects."""
    if text.strip()[:1] != "{":
        return text
    try:
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            return text
    except (json.JSONDecodeError, ValueError):
        return text

    items = list(parsed.items())
    if items:
        key = str(items[0][0])
        items.append((key, items[0][1]))
    else:
        items.append(("dup", 0))
    return json.dumps(dict(items))


def _mutate_http(
    data: bytes, structure: StructureKind
) -> list[MutatedSeed]:
    """Generate structural mutants for HTTP inputs."""
    mutants: list[MutatedSeed] = []

    try:
        text = data.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")

    lines = text.split("\n")
    header_lines = [
        line for line in lines if line.strip() and not line.startswith(" ")
    ]
    has_content_length = any(
        line.lower().startswith("content-length:") for line in header_lines
    )
    has_transfer_encoding = any(
        line.lower().startswith("transfer-encoding:") for line in header_lines
    )
    host_lines = [
        line for line in header_lines if line.lower().startswith("host:")
    ]

    mutated_headers = list(header_lines)

    if has_content_length:
        mutated_headers = [
            (
                line
                if not line.lower().startswith("content-length:")
                else "Content-Length: 999999999999\n"
            )
            for line in mutated_headers
        ]
        mutants.append(
            _mutant(
                "content_length_mismatch",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP Content-Length mismatch (huge)",
            )
        )

        mutated_headers_neg = [
            (
                line
                if not line.lower().startswith("content-length:")
                else "Content-Length: -1\n"
            )
            for line in mutated_headers
        ]
        mutants.append(
            _mutant(
                "content_length_mismatch",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers_neg) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP Content-Length mismatch (negative)",
            )
        )

        mutated_headers_zero = [
            (
                line
                if not line.lower().startswith("content-length:")
                else "Content-Length: 0\n"
            )
            for line in mutated_headers
        ]
        mutants.append(
            _mutant(
                "content_length_mismatch",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers_zero) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP Content-Length mismatch (zero)",
            )
        )
    else:
        header_line = "Content-Length: 1000000000"
        mutated_headers.insert(1, header_line)
        mutants.append(
            _mutant(
                "content_length_mismatch",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP Content-Length injection (huge)",
            )
        )

    if has_transfer_encoding:
        mutated_headers = [
            (
                line
                if not line.lower().startswith("transfer-encoding:")
                else "Transfer-Encoding: chunked\n"
            )
            for line in mutated_headers
        ]
    else:
        mutated_headers.append("Transfer-Encoding: chunked")
    mutants.append(
        _mutant(
            "header_smuggling",
            structure,
            _truncate(
                (
                    "\n".join(mutated_headers) + "\n\n"
                ).encode("utf-8", errors="replace")
            ),
            "HTTP Content-Length/Transfer-Encoding smuggling",
        )
    )

    if host_lines:
        mutated_headers = [
            (
                line
                if not line.lower().startswith("host:")
                else "Host: evil.example.com\n"
            )
            for line in mutated_headers
        ]
        mutated_headers.extend(host_lines)
        mutants.append(
            _mutant(
                "duplicate_header",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP duplicate Host header",
            )
        )
    else:
        mutated_headers.append("Host: evil.example.com")
        mutants.append(
            _mutant(
                "duplicate_header",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_headers) + "\n\n"
                    ).encode("utf-8", errors="replace")
                ),
                "HTTP Host header injection",
            )
        )

    if lines and " HTTP/" in lines[0]:
        request_line = lines[0].replace(
            "HTTP/", " /../../../etc/passwd HTTP/"
        )
        rest = "\n".join(lines[1:])
        payload = (
            request_line + ("\n" + rest if rest else "") + "\n\n"
        )
        mutants.append(
            _mutant(
                "path_traversal",
                structure,
                _truncate(payload.encode("utf-8", errors="replace")),
                "HTTP path traversal request",
            )
        )

    if lines:
        request_line = lines[0]
        for _ in range(4096):
            request_line += "A"
        rest = "\n".join(lines[1:])
        payload = request_line + ("\n" + rest if rest else "") + "\n\n"
        mutants.append(
            _mutant(
                "oversized_header",
                structure,
                _truncate(payload.encode("utf-8", errors="replace")),
                "HTTP oversized header value",
            )
        )

    if lines:
        request_line = lines[0].replace("HTTP/", "HTTP/9.9")
        rest = "\n".join(lines[1:])
        payload = (
            request_line + ("\n" + rest if rest else "") + "\n\n"
        )
        mutants.append(
            _mutant(
                "malformed_version",
                structure,
                _truncate(payload.encode("utf-8", errors="replace")),
                "HTTP malformed version",
            )
        )

    return mutants


def _mutate_tlv(
    data: bytes, structure: StructureKind
) -> list[MutatedSeed]:
    """Generate structural mutants for TLV inputs."""
    mutants: list[MutatedSeed] = []

    tag = data[0] if data else 0x01
    length_bytes = data[2:4] if len(data) >= 4 else b"\x00\x00"
    body = data[4:] if len(data) > 4 else b""

    big_endian_len = (
        struct.unpack(">H", length_bytes)[0] if len(data) >= 4 else 0
    )

    inflated = struct.pack(">H", 0xFFFF) + body[:0xFFFF]
    mutants.append(
        _mutant(
            "length_inflation",
            structure,
            _truncate(tag.to_bytes(1, "big") + inflated[1:]),
            "TLV length-field inflation",
        )
    )

    underflow = struct.pack(">H", 0) + body
    mutants.append(
        _mutant(
            "length_underflow",
            structure,
            _truncate(tag.to_bytes(1, "big") + underflow),
            "TLV length-field underflow",
        )
    )

    truncated = struct.pack(
        ">H", max(1, big_endian_len // 2)
    ) + body[: max(1, big_endian_len // 2)]
    mutants.append(
        _mutant(
            "truncated_payload",
            structure,
            _truncate(tag.to_bytes(1, "big") + truncated),
            "TLV truncated payload",
        )
    )

    garbage = data + b"\x00" * 64 + b"\xFF" * 16
    mutants.append(
        _mutant(
            "trailing_garbage",
            structure,
            _truncate(garbage),
            "TLV trailing garbage bytes",
        )
    )

    flipped_tag = bytes([0xFF]) + data[1:]
    mutants.append(
        _mutant(
            "flipped_tag",
            structure,
            _truncate(flipped_tag),
            "TLV flipped tag byte (0xFF)",
        )
    )
    flipped_tag_zero = bytes([0x00]) + data[1:]
    mutants.append(
        _mutant(
            "flipped_tag",
            structure,
            _truncate(flipped_tag_zero),
            "TLV flipped tag byte (0x00)",
        )
    )

    repeated = data * 4
    mutants.append(
        _mutant(
            "repeated_frame",
            structure,
            _truncate(repeated),
            "TLV repeated frame concatenation",
        )
    )

    return mutants


def _mutate_kv(
    data: bytes, structure: StructureKind
) -> list[MutatedSeed]:
    """Generate structural mutants for key/value inputs."""
    mutants: list[MutatedSeed] = []

    try:
        text = data.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")

    lines = [line for line in text.split("\n") if line.strip()]
    if not lines:
        return mutants

    mutated_lines: list[str] = []
    seen_keys: set[str] = set()
    duplicate_key: str | None = None

    for line in lines:
        key = line.split("=", 1)[0].split(":", 1)[0].strip()
        if key in seen_keys and duplicate_key is None:
            duplicate_key = key
        seen_keys.add(key)
        mutated_lines.append(line)

    if duplicate_key is not None:
        for index, line in enumerate(mutated_lines):
            if line.split("=", 1)[0].split(":", 1)[0].strip() == duplicate_key:
                if "=" in line:
                    mutated_lines[index] = f"{duplicate_key}=override"
                else:
                    mutated_lines[index] = f"{duplicate_key}: override"
        mutants.append(
            _mutant(
                "duplicate_key",
                structure,
                _truncate(
                    (
                        "\n".join(mutated_lines) + "\n"
                    ).encode("utf-8", errors="replace")
                ),
                "KV duplicate key override",
            )
        )

    for index, line in enumerate(mutated_lines):
        if "=" in line:
            key, _, value = line.partition("=")
            mutated_lines[index] = f"{key}="
        else:
            key, _, value = line.partition(":")
            mutated_lines[index] = f"{key}:"
    mutants.append(
        _mutant(
            "empty_value",
            structure,
            _truncate(
                (
                    "\n".join(mutated_lines) + "\n"
                ).encode("utf-8", errors="replace")
            ),
            "KV empty value",
        )
    )

    for index, line in enumerate(mutated_lines):
        if "=" in line:
            key, _, value = line.partition("=")
            mutated_lines[index] = f"{key}=" + "B" * 4096
        else:
            key, _, value = line.partition(":")
            mutated_lines[index] = f"{key}:" + "B" * 4096
    mutants.append(
        _mutant(
            "huge_value",
            structure,
            _truncate(
                (
                    "\n".join(mutated_lines) + "\n"
                ).encode("utf-8", errors="replace")
            ),
            "KV huge value",
        )
    )

    for index, line in enumerate(mutated_lines):
        if "=" in line:
            key, _, value = line.partition("=")
            mutated_lines[index] = f"{key}=\x00"
        else:
            key, _, value = line.partition(":")
            mutated_lines[index] = f"{key}:\x00"
    mutants.append(
        _mutant(
            "nul_byte",
            structure,
            _truncate(
                (
                    "\n".join(mutated_lines) + "\n"
                ).encode("utf-8", errors="replace")
            ),
            "KV NUL byte in value",
        )
    )

    for index, line in enumerate(mutated_lines):
        if "=" in line:
            key, _, value = line.partition("=")
            mutated_lines[index] = f"{key}=-2147483648"
        else:
            key, _, value = line.partition(":")
            mutated_lines[index] = f"{key}:-2147483648"
    mutants.append(
        _mutant(
            "boundary_integer",
            structure,
            _truncate(
                (
                    "\n".join(mutated_lines) + "\n"
                ).encode("utf-8", errors="replace")
            ),
            "KV boundary integer value",
        )
    )

    for index, line in enumerate(mutated_lines):
        if "=" in line:
            key, _, value = line.partition("=")
            mutated_lines[index] = f"{key}{value}"
        else:
            key, _, value = line.partition(":")
            mutated_lines[index] = f"{key}{value}"
    mutants.append(
        _mutant(
            "missing_delimiter",
            structure,
            _truncate(
                (
                    "\n".join(mutated_lines) + "\n"
                ).encode("utf-8", errors="replace")
            ),
            "KV missing delimiter",
        )
    )

    return mutants


def _mutate_generic(
    data: bytes, structure: StructureKind
) -> list[MutatedSeed]:
    """Generate structural mutants for generic binary inputs."""
    mutants: list[MutatedSeed] = []

    if not data:
        data = b"\x00\x00\x00\x00"

    magic_values = (
        b"\x00\x00\x00\x00",
        b"\x7f\xff\xff\xff",
        b"\xff\xff\xff\xff",
    )
    for magic in magic_values:
        payload = magic + data[4:]
        mutants.append(
            _mutant(
                "magic_integer",
                structure,
                _truncate(payload),
                "Generic magic-integer substitution",
            )
        )

    for index in range(min(8, len(data))):
        flipped = bytearray(data)
        flipped[index] ^= 0x01
        mutants.append(
            _mutant(
                "bit_flip",
                structure,
                _truncate(bytes(flipped)),
                f"Generic bit flip at byte {index}",
            )
        )

    if len(data) >= 2:
        half = len(data) // 2
        duplicated = data[:half] + data[:half]
        mutants.append(
            _mutant(
                "slice_duplication",
                structure,
                _truncate(duplicated),
                "Generic slice duplication",
            )
        )

    for ratio in (0x1, 0x2, 0x4):
        truncated = data[: max(1, len(data) // ratio)]
        mutants.append(
            _mutant(
                "truncation",
                structure,
                _truncate(truncated),
                f"Generic truncation (1/{ratio})",
            )
        )

    nul_inserted = (
        data[: len(data) // 2]
        + b"\x00" * 32
        + data[len(data) // 2 :]
    )
    mutants.append(
        _mutant(
            "nul_insertion",
            structure,
            _truncate(nul_inserted),
            "Generic NUL byte insertion",
        )
    )

    format_string = b"%s%s%n%s%s%n"
    injected = (
        data[: len(data) // 2]
        + format_string
        + data[len(data) // 2 :]
    )
    mutants.append(
        _mutant(
            "format_string",
            structure,
            _truncate(injected),
            "Generic format-string injection",
        )
    )

    return mutants


_MUTATORS = {
    "json": _mutate_json,
    "http": _mutate_http,
    "tlv": _mutate_tlv,
    "kv": _mutate_kv,
    "generic": _mutate_generic,
}


def mutate_seed_structure_aware(
    data: bytes,
    *,
    max_mutants: int = 16,
    force_structure: StructureKind | None = None,
) -> MutationBatchReport:
    """Generate deterministic, deduplicated structural mutants.

    Caps output at ``max_mutants`` and caps mutant size at ``65536`` bytes.
    """
    structure = force_structure or detect_seed_structure(data)

    mutator = _MUTATORS.get(structure, _mutate_generic)
    raw_mutants = mutator(data, structure)

    seen: set[str] = set()
    mutants: list[MutatedSeed] = []
    for mutant in raw_mutants:
        if mutant.sha256 in seen:
            continue
        seen.add(mutant.sha256)
        mutants.append(mutant)
        if len(mutants) >= max_mutants:
            break

    return MutationBatchReport(
        detected_structure=structure,
        input_size_bytes=len(data),
        mutants_generated=len(raw_mutants),
        unique_mutants=len(mutants),
        mutants=mutants,
    )


def mutate_corpus_directory(
    corpus_dir: Path,
    out_dir: Path,
    *,
    max_mutants_per_seed: int = 8,
) -> dict[str, Any]:
    """Walk a corpus directory and write structural mutants to ``out_dir``."""
    corpus_path = Path(corpus_dir)
    output_path = Path(out_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    seed_files = sorted(
        file
        for file in corpus_path.rglob("*")
        if file.is_file()
        and not file.name.startswith(".")
        and not any(part.startswith(".") for part in file.parts)
    )

    seeds_read = 0
    mutants_written = 0
    structures_seen: set[StructureKind] = set()
    seen_hashes: set[str] = set()

    for seed_file in seed_files:
        try:
            seed_data = seed_file.read_bytes()
        except OSError:
            continue

        seeds_read += 1
        report = mutate_seed_structure_aware(
            seed_data, max_mutants=max_mutants_per_seed
        )
        structures_seen.add(report.detected_structure)

        for mutant in report.mutants:
            if mutant.sha256 in seen_hashes:
                continue
            seen_hashes.add(mutant.sha256)

            mutant_file = output_path / f"{mutant.sha256}.bin"
            try:
                mutant_file.write_bytes(mutant.payload)
            except OSError:
                continue
            mutants_written += 1

    return {
        "seeds_read": seeds_read,
        "mutants_written": mutants_written,
        "structures_seen": sorted(structures_seen),
        "out_dir": str(output_path),
    }
