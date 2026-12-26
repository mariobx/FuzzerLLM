"""Protocol-Tailored Offline Boundary Seed Pack Synthesizer (M655)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_PROTOCOLS: tuple[str, ...] = (
    "http", "json", "yaml", "xml", "tlv", "sql", "dns", "utf8", "generic",
)


@dataclass(frozen=True)
class SeedPackEntry:
    """A single synthesized seed file in the pack."""

    filename: str
    protocol: str
    size_bytes: int
    sha256: str
    description: str

    def to_dict(self) -> dict[str, object]:
        return {
            "filename": self.filename,
            "protocol": self.protocol,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "description": self.description,
        }


@dataclass(frozen=True)
class SeedPackManifest:
    """Manifest describing a written seed pack."""

    protocol: str
    out_dir: str
    seed_count: int
    total_bytes: int
    entries: tuple[SeedPackEntry, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "protocol": self.protocol,
            "out_dir": self.out_dir,
            "seed_count": self.seed_count,
            "total_bytes": self.total_bytes,
            "entries": [e.to_dict() for e in self.entries],
        }


def _seeds_http() -> list[tuple[str, bytes, str]]:
    return [
        (
            "http_minimal_get.txt",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            "Minimal valid GET request",
        ),
        (
            "http_chunked_te_edge.txt",
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"0\r\n\r\n0\r\n",
            "Chunked TE edge with double zero terminator",
        ),
        (
            "http_dup_cl_smuggle.txt",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n"
            b"Content-Length: 4\r\n\r\nabcdef",
            "Duplicate Content-Length smuggling probe",
        ),
        (
            "http_long_header.txt",
            b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: " + b"A" * 8192 + b"\r\n\r\n",
            "Long header line (8KB padding)",
        ),
        (
            "http_malformed_crlf.txt",
            b"GET / HTTP/1.1\nHost: a\nX-Bad\r\n\r\n",
            "Malformed CRLF with bare LF separators",
        ),
    ]


def _seeds_json() -> list[tuple[str, bytes, str]]:
    return [
        (
            "json_empty_object.txt",
            b"{}",
            "Empty JSON object",
        ),
        (
            "json_deep_nest.txt",
            b"[" * 128 + b"]" * 128,
            "Deeply nested arrays (128 levels)",
        ),
        (
            "json_int64_overflow.txt",
            b'{"max": 9223372036854775807, "over": 9223372036854775808}',
            "Int64 boundary and overflow",
        ),
        (
            "json_exponent_overflow.txt",
            b'{"e": 1e309, "neg": 1e-400}',
            "Exponent overflow positive and underflow",
        ),
        (
            "json_lone_surrogate.txt",
            b'{"k": "\\ud800"}',
            "Lone unicode surrogate escape",
        ),
        (
            "json_dup_keys.txt",
            b'{"a": 1, "a": 2, "a": 3}',
            "Duplicate keys in object",
        ),
    ]


def _seeds_yaml() -> list[tuple[str, bytes, str]]:
    return [
        (
            "yaml_alias_bomb.txt",
            b"a: &x [\"p\",\"q\",\"r\",\"s\"]\n"
            b"b: &y [*x, *x, *x, *x]\n"
            b"c: &z [*y, *y, *y, *y]\n"
            b"d: &w [*z, *z, *z, *z]\n",
            "Alias anchor bomb (4-level safe expansion)",
        ),
        (
            "yaml_block_scalar_chomp.txt",
            b"key: |-\n  line1\n  line2\n"
            b"keep: |+\n  line3\n\n"
            b"strip: |>\n  folded\n",
            "Block scalar chomp indicators strip/keep/fold",
        ),
        (
            "yaml_octal_bool_edge.txt",
            b"a: 0o777\nb: yes\nc: no\nd: 0x1A\ne: 1_000\n",
            "Octal and bool coercion edge cases",
        ),
        (
            "yaml_null_key_map.txt",
            b"? null\n: value\n~ : tilde_key\n",
            "Null key mapping and explicit key syntax",
        ),
    ]


def _seeds_xml() -> list[tuple[str, bytes, str]]:
    return [
        (
            "xml_empty_root.txt",
            b"<root></root>",
            "Empty root element",
        ),
        (
            "xml_cdata_boundary.txt",
            b"<r><![CDATA[data]]]></r>",
            "CDATA boundary with nested close marker",
        ),
        (
            "xml_entity_ref.txt",
            b'<!DOCTYPE r [<!ENTITY xxe "test">]><r>&xxe;</r>',
            "Entity reference probe",
        ),
        (
            "xml_deep_tag_nest.txt",
            b"<a>" * 64 + b"</a>" * 64,
            "Deep tag nesting (64 levels)",
        ),
        (
            "xml_attr_quote_mix.txt",
            b"""<r a='v1' b="v2" c='v3'/>""",
            "Mixed attribute quoting styles",
        ),
    ]


def _seeds_tlv() -> list[tuple[str, bytes, str]]:
    return [
        (
            "tlv_valid_frame.txt",
            bytes([0x01, 0x04]) + b"test",
            "Exact valid frame (type=1, len=4, payload=test)",
        ),
        (
            "tlv_zero_len_frame.txt",
            bytes([0x02, 0x00]),
            "Zero-length payload frame",
        ),
        (
            "tlv_len_exceeds_data.txt",
            bytes([0x03, 0x10]) + b"short",
            "Declared length (16) exceeds actual bytes (5)",
        ),
        (
            "tlv_max_u16_len.txt",
            bytes([0x04, 0xFF]) + bytes([0x04, 0xFF, 0x00]) + b"\x00" * 0xFF02,
            "Max u16 length header (65535)",
        ),
        (
            "tlv_concat_multi_frame.txt",
            bytes([0x01, 0x02]) + b"AB" + bytes([0x02, 0x02]) + b"CD"
            + bytes([0x03, 0x02]) + b"EF",
            "Concatenated multi-frame stream",
        ),
    ]


def _seeds_sql() -> list[tuple[str, bytes, str]]:
    return [
        (
            "sql_nested_subselect.txt",
            b"SELECT * FROM t WHERE id IN "
            b"(SELECT id FROM (SELECT id FROM u WHERE x=1) sub) "
            b"AND v>0",
            "Nested subselect query",
        ),
        (
            "sql_comment_delim_edge.txt",
            b"SELECT 1 /* unclosed comment",
            "Unclosed block comment delimiter edge",
        ),
        (
            "sql_bind_placeholder_mix.txt",
            b"SELECT ?, $1, :name, %s FROM t WHERE a=? AND b=$2",
            "Mixed bind placeholder styles",
        ),
        (
            "sql_quoted_ident_escape.txt",
            b'SELECT "col""name" FROM "tbl""x"',
            "Quoted identifier with doubled-quote escape",
        ),
    ]


def _seeds_dns() -> list[tuple[str, bytes, str]]:
    minimal_query = (
        b"\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x01"
        b"\x03www\x06google\x03com\x00"
        b"\x00\x01\x00\x01"
    )
    pointer_loop = b"\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x0c\xc0\x00"
    root_empty = (
        b"\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x01\x00\x01"
    )
    oversized_label = (
        b"\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\xff" + b"A" * 200 + b"\x00\x01\x00\x01"
    )
    return [
        ("dns_minimal_query.txt", minimal_query, "Minimal DNS query header"),
        ("dns_pointer_loop.txt", pointer_loop, "Label pointer compression loop"),
        ("dns_root_empty_label.txt", root_empty, "Root empty label query"),
        ("dns_oversized_label.txt", oversized_label, "Oversized label length (255)"),
    ]


def _seeds_utf8() -> list[tuple[str, bytes, str]]:
    return [
        (
            "utf8_cjk_emoji.txt",
            b"\xe4\xb8\xad\xe6\x96\x87\xf0\x9f\x98\x80",
            "Valid multi-byte CJK and emoji sequences",
        ),
        (
            "utf8_overlong_nul.txt",
            b"\xc0\x80",
            "Overlong 2-byte NUL encoding",
        ),
        (
            "utf8_truncated_3byte.txt",
            b"\xe2\x82",
            "Truncated 3-byte sequence",
        ),
        (
            "utf8_bom_nul_mix.txt",
            b"\xef\xbb\xbf\x00\x00abc\x00",
            "BOM followed by NUL bytes and text",
        ),
    ]


def _seeds_generic() -> list[tuple[str, bytes, str]]:
    return [
        ("generic_empty.txt", b"", "Empty file"),
        ("generic_single_nul.txt", b"\x00", "Single NUL byte"),
        ("generic_ff_run.txt", b"\xff" * 256, "0xFF byte run (256 bytes)"),
        (
            "generic_int32_le.txt",
            b"\xff\xff\xff\xff",
            "Int32 LE max unsigned boundary",
        ),
        (
            "generic_int32_be.txt",
            b"\x7f\xff\xff\xff",
            "Int32 BE max signed boundary",
        ),
        (
            "generic_int64_le.txt",
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
            "Int64 LE max unsigned boundary",
        ),
        (
            "generic_int64_be.txt",
            b"\x7f\xff\xff\xff\xff\xff\xff\xff",
            "Int64 BE max signed boundary",
        ),
        (
            "generic_path_traversal.txt",
            b"../../etc/passwd",
            "Path traversal string",
        ),
    ]


_PROTOCOL_SEEDS: dict[str, list[tuple[str, bytes, str]]] = {
    "http": _seeds_http,
    "json": _seeds_json,
    "yaml": _seeds_yaml,
    "xml": _seeds_xml,
    "tlv": _seeds_tlv,
    "sql": _seeds_sql,
    "dns": _seeds_dns,
    "utf8": _seeds_utf8,
    "generic": _seeds_generic,
}


def build_seed_pack(protocol: str) -> list[tuple[str, bytes, str]]:
    """Build a deterministic list of boundary seed files for *protocol*."""
    normalized = protocol.strip().lower()

    if normalized == "all":
        results: list[tuple[str, bytes, str]] = []
        for proto in _PROTOCOL_SEEDS:
            results.extend(_PROTOCOL_SEEDS[proto]())
        return results

    if normalized not in _PROTOCOL_SEEDS:
        normalized = "generic"

    return _PROTOCOL_SEEDS[normalized]()


def write_seed_pack(
    protocol: str,
    out_dir: Path,
    *,
    write_manifest: bool = True,
) -> SeedPackManifest:
    """Write seed files to *out_dir* and return the pack manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)

    seeds = build_seed_pack(protocol)
    normalized = protocol.strip().lower()
    if normalized == "all":
        manifest_protocol = "all"
    elif normalized not in _PROTOCOL_SEEDS:
        manifest_protocol = "generic"
    else:
        manifest_protocol = normalized

    entries: list[SeedPackEntry] = []
    total_bytes = 0

    for filename, raw_bytes, description in seeds:
        safe_name = Path(filename).name
        file_path = out_dir / safe_name
        file_path.write_bytes(raw_bytes)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        size = len(raw_bytes)
        total_bytes += size
        entries.append(
            SeedPackEntry(
                filename=safe_name,
                protocol=manifest_protocol,
                size_bytes=size,
                sha256=digest,
                description=description,
            )
        )

    manifest = SeedPackManifest(
        protocol=manifest_protocol,
        out_dir=str(out_dir),
        seed_count=len(entries),
        total_bytes=total_bytes,
        entries=tuple(entries),
    )

    if write_manifest:
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest.to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )

    return manifest