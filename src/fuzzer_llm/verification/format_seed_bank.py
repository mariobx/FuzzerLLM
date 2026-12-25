"""M271 12-Format Valid + Boundary Seed Bank.

Deterministically generates syntactically valid minimal seeds plus
boundary-corrupted variants for 12 real-world developer file & protocol
formats.  Pure Python stdlib only — zero external deps, zero target
execution.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

SeedFormat = Literal[
    "png",
    "zip",
    "tar",
    "elf",
    "pdf",
    "sqlite",
    "jwt",
    "http",
    "dns",
    "protobuf",
    "cbor",
    "tls",
]

_ALL_FORMATS: list[SeedFormat] = [
    "png",
    "zip",
    "tar",
    "elf",
    "pdf",
    "sqlite",
    "jwt",
    "http",
    "dns",
    "protobuf",
    "cbor",
    "tls",
]


@dataclass
class FormatSeed:
    """A single seed specimen for a given format and variant."""

    format_name: SeedFormat
    variant: str
    filename: str
    payload: bytes
    description: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict with length, sha256, and hex preview."""
        return {
            "format_name": self.format_name,
            "variant": self.variant,
            "filename": self.filename,
            "length": len(self.payload),
            "sha256": hashlib.sha256(self.payload).hexdigest(),
            "payload_hex_preview": self.payload[:32].hex(),
            "description": self.description,
        }


def list_seed_formats() -> list[SeedFormat]:
    """Return all 12 supported format names."""
    return list(_ALL_FORMATS)


# ---------------------------------------------------------------------------
# PNG
# ---------------------------------------------------------------------------

def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    """Build a PNG chunk: 4-byte length + type + data + CRC32."""
    return (
        struct.pack(">I", len(data))
        + chunk_type
        + data
        + struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)
    )


def _build_png_seeds() -> list[FormatSeed]:
    """Generate valid 1x1 PNG plus boundary variants."""
    # Valid 1x1 red pixel PNG
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)  # 1x1, 8-bit, RGB
    raw_row = b"\x00\xff\x00\x00"  # filter byte + RGB pixel
    idat_data = zlib.compress(raw_row)
    png_valid = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr_data)
        + _png_chunk(b"IDAT", idat_data)
        + _png_chunk(b"IEND", b"")
    )

    # Oversized dimensions IHDR variant (width=0xFFFFFFFF, height=0xFFFFFFFF)
    ihdr_oversized = struct.pack(">IIBBBBB", 0xFFFFFFFF, 0xFFFFFFFF, 8, 2, 0, 0, 0)
    png_oversized = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr_oversized)
        + _png_chunk(b"IDAT", idat_data)
        + _png_chunk(b"IEND", b"")
    )

    # Bad CRC variant: corrupt the CRC of the IHDR chunk
    ihdr_chunk = _png_chunk(b"IHDR", ihdr_data)
    bad_crc = struct.pack(">I", 0xDEADBEEF)
    ihdr_bad_crc = ihdr_chunk[:12] + bad_crc
    png_bad_crc = (
        b"\x89PNG\r\n\x1a\n"
        + ihdr_bad_crc
        + _png_chunk(b"IDAT", idat_data)
        + _png_chunk(b"IEND", b"")
    )

    return [
        FormatSeed(
            format_name="png",
            variant="minimal_valid",
            filename="seed_png_valid.png",
            payload=png_valid,
            description="Valid 1x1 red pixel PNG with correct CRCs",
        ),
        FormatSeed(
            format_name="png",
            variant="boundary_length",
            filename="seed_png_oversized.png",
            payload=png_oversized,
            description="PNG with 0xFFFFFFFF dimensions in IHDR",
        ),
        FormatSeed(
            format_name="png",
            variant="corrupted_checksum",
            filename="seed_png_bad_crc.png",
            payload=png_bad_crc,
            description="PNG with corrupted IHDR CRC32",
        ),
    ]


# ---------------------------------------------------------------------------
# ZIP
# ---------------------------------------------------------------------------

def _build_zip_seeds() -> list[FormatSeed]:
    """Generate valid ZIP plus boundary variants."""
    # Valid ZIP with hello.txt
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hello.txt", "Hello, World!\n")
    zip_valid = buf.getvalue()

    # Truncated central-directory variant: cut off the last 20 bytes
    zip_truncated = zip_valid[: max(0, len(zip_valid) - 20)]

    # Empty archive variant: just the EOCD record
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0)
    zip_empty = eocd

    return [
        FormatSeed(
            format_name="zip",
            variant="minimal_valid",
            filename="seed_zip_valid.zip",
            payload=zip_valid,
            description="Valid ZIP archive containing hello.txt",
        ),
        FormatSeed(
            format_name="zip",
            variant="truncated_header",
            filename="seed_zip_truncated.zip",
            payload=zip_truncated,
            description="ZIP with truncated central directory",
        ),
        FormatSeed(
            format_name="zip",
            variant="boundary_length",
            filename="seed_zip_empty.zip",
            payload=zip_empty,
            description="Empty ZIP archive (EOCD only)",
        ),
    ]


# ---------------------------------------------------------------------------
# TAR
# ---------------------------------------------------------------------------

def _build_tar_seeds() -> list[FormatSeed]:
    """Generate valid ustar TAR plus boundary variants."""
    # Valid ustar TAR with entry.txt
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo("entry.txt")
        data = b"tar entry content\n"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    tar_valid = buf.getvalue()

    # Zero-block variant: just two 512-byte zero blocks (end-of-archive marker)
    tar_zero = b"\x00" * 1024

    # Boundary-size header variant: name field filled to 100 bytes
    name = b"A" * 100
    header = bytearray(512)
    header[0:100] = name
    header[100:108] = b"0000000"  # mode
    header[108:116] = b"0000000"  # uid
    header[116:124] = b"0000000"  # gid
    header[124:136] = b"0000000"  # size
    header[136:148] = b"0000000"  # mtime
    header[156:157] = b"0"  # typeflag
    header[257:262] = b"ustar"
    header[262:263] = b"0"
    header[263:265] = b"00"
    tar_boundary = bytes(header) + b"\x00" * 512

    return [
        FormatSeed(
            format_name="tar",
            variant="minimal_valid",
            filename="seed_tar_valid.tar",
            payload=tar_valid,
            description="Valid ustar TAR containing entry.txt",
        ),
        FormatSeed(
            format_name="tar",
            variant="boundary_length",
            filename="seed_tar_boundary.tar",
            payload=tar_boundary,
            description="TAR with 100-byte name field boundary",
        ),
        FormatSeed(
            format_name="tar",
            variant="truncated_header",
            filename="seed_tar_zero.tar",
            payload=tar_zero,
            description="TAR with only end-of-archive zero blocks",
        ),
    ]


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------

def _build_elf_seeds() -> list[FormatSeed]:
    """Generate minimal ELF64 header plus boundary variants."""
    # Valid 64-byte ELF64 header (little-endian x86_64)
    e_ident = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00"
    e_type = struct.pack("<H", 2)  # ET_EXEC
    e_machine = struct.pack("<H", 62)  # EM_X86_64
    e_version = struct.pack("<I", 1)
    e_entry = struct.pack("<Q", 0x400000)
    e_phoff = struct.pack("<Q", 64)
    e_shoff = struct.pack("<Q", 0)
    e_flags = struct.pack("<I", 0)
    e_ehsize = struct.pack("<H", 64)
    e_phentsize = struct.pack("<H", 56)
    e_phnum = struct.pack("<H", 1)
    e_shentsize = struct.pack("<H", 64)
    e_shnum = struct.pack("<H", 0)
    e_shstrndx = struct.pack("<H", 0)
    elf_valid = e_ident + e_type + e_machine + e_version + e_entry + e_phoff + e_shoff + e_flags + e_ehsize + e_phentsize + e_phnum + e_shentsize + e_shnum + e_shstrndx

    # Truncated 16-byte ELF header
    elf_truncated = elf_valid[:16]

    # Bogus program header count variant (e_phnum = 0xFFFF)
    elf_bogus = elf_valid[:54] + struct.pack("<H", 0xFFFF) + elf_valid[56:]

    return [
        FormatSeed(
            format_name="elf",
            variant="minimal_valid",
            filename="seed_elf_valid.elf",
            payload=elf_valid,
            description="Minimal 64-byte ELF64 header (x86_64)",
        ),
        FormatSeed(
            format_name="elf",
            variant="truncated_header",
            filename="seed_elf_truncated.elf",
            payload=elf_truncated,
            description="Truncated 16-byte ELF header",
        ),
        FormatSeed(
            format_name="elf",
            variant="boundary_length",
            filename="seed_elf_bogus_phnum.elf",
            payload=elf_bogus,
            description="ELF with bogus 0xFFFF program header count",
        ),
    ]


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def _build_pdf_seeds() -> list[FormatSeed]:
    """Generate minimal valid PDF plus boundary variants."""
    # Minimal valid PDF 1.4
    pdf_valid = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
        b"xref\n0 4\n"
        b"0000000000 65535 f \n"
        b"0000000009 00000 n \n"
        b"0000000052 00000 n \n"
        b"0000000099 00000 n \n"
        b"trailer\n<< /Size 4 /Root 1 0 R >>\n"
        b"startxref\n165\n"
        b"%%EOF\n"
    )

    # Malformed xref variant
    pdf_bad_xref = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"xref\n0 2\n"
        b"0000000000 65535 f \n"
        b"0000000009 00000 n \n"
        b"trailer\n<< /Size 2 /Root 1 0 R >>\n"
        b"startxref\n99\n"
        b"%%EOF\n"
    )

    # Deeply nested array variant
    pdf_nested = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [[[[[[1 2 3]]]]] >>\nendobj\n"
        b"xref\n0 4\n"
        b"0000000000 65535 f \n"
        b"0000000009 00000 n \n"
        b"0000000052 00000 n \n"
        b"0000000099 00000 n \n"
        b"trailer\n<< /Size 4 /Root 1 0 R >>\n"
        b"startxref\n165\n"
        b"%%EOF\n"
    )

    return [
        FormatSeed(
            format_name="pdf",
            variant="minimal_valid",
            filename="seed_pdf_valid.pdf",
            payload=pdf_valid,
            description="Minimal valid PDF 1.4 document",
        ),
        FormatSeed(
            format_name="pdf",
            variant="corrupted_checksum",
            filename="seed_pdf_bad_xref.pdf",
            payload=pdf_bad_xref,
            description="PDF with malformed xref table",
        ),
        FormatSeed(
            format_name="pdf",
            variant="boundary_length",
            filename="seed_pdf_nested.pdf",
            payload=pdf_nested,
            description="PDF with deeply nested array in page object",
        ),
    ]


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------

def _build_sqlite_seeds() -> list[FormatSeed]:
    """Generate minimal SQLite 3 header plus boundary variants."""
    # Valid 100-byte SQLite 3 header
    header = bytearray(100)
    header[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", header, 16, 4096)  # page size
    header[18] = 1  # file format write version
    header[19] = 1  # file format read version
    header[20] = 0  # reserved space
    header[21] = 64  # max payload fraction
    header[22] = 32  # min payload fraction
    header[23] = 65  # leaf payload fraction
    struct.pack_into(">I", header, 24, 0)  # file change counter
    struct.pack_into(">I", header, 28, 0)  # database size in pages
    struct.pack_into(">I", header, 32, 0)  # first freelist trunk page
    struct.pack_into(">I", header, 36, 0)  # total freelist pages
    struct.pack_into(">I", header, 40, 1)  # schema cookie
    struct.pack_into(">I", header, 44, 0)  # schema format number
    struct.pack_into(">I", header, 48, 0)  # default page cache size
    struct.pack_into(">I", header, 52, 0)  # largest root b-tree page
    struct.pack_into(">I", header, 56, 0)  # database size in pages (write)
    struct.pack_into(">I", header, 60, 0)  # file change counter (write)
    struct.pack_into(">I", header, 64, 0)  # version-valid-for number
    struct.pack_into(">I", header, 68, 0)  # SQLite version number
    sqlite_valid = bytes(header)

    # Boundary page-size 0x0001 variant
    header_boundary = bytearray(sqlite_valid)
    struct.pack_into(">H", header_boundary, 16, 1)  # page size = 1
    sqlite_boundary = bytes(header_boundary)

    # Truncated header (only 16 bytes)
    sqlite_truncated = sqlite_valid[:16]

    return [
        FormatSeed(
            format_name="sqlite",
            variant="minimal_valid",
            filename="seed_sqlite_valid.db",
            payload=sqlite_valid,
            description="Minimal 100-byte SQLite 3 database header",
        ),
        FormatSeed(
            format_name="sqlite",
            variant="boundary_length",
            filename="seed_sqlite_boundary.db",
            payload=sqlite_boundary,
            description="SQLite with boundary page size 0x0001",
        ),
        FormatSeed(
            format_name="sqlite",
            variant="truncated_header",
            filename="seed_sqlite_truncated.db",
            payload=sqlite_truncated,
            description="Truncated SQLite header (16 bytes)",
        ),
    ]


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    """Base64url encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_jwt_seeds() -> list[FormatSeed]:
    """Generate valid JWT plus boundary variants."""
    # Valid HS256 JWT
    header = json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":"))
    payload = json.dumps({"sub": "test", "exp": 1900000000}, separators=(",", ":"))
    signature = "sig"
    jwt_valid = f"{_b64url_encode(header.encode())}.{_b64url_encode(payload.encode())}.{_b64url_encode(signature.encode())}"

    # alg:none edge test
    header_none = json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":"))
    payload_none = json.dumps({"sub": "test", "exp": 1900000000}, separators=(",", ":"))
    jwt_none = f"{_b64url_encode(header_none.encode())}.{_b64url_encode(payload_none.encode())}."

    # Malformed padding variant
    jwt_bad_padding = f"{_b64url_encode(header.encode())}.{_b64url_encode(payload.encode())}.abc="

    return [
        FormatSeed(
            format_name="jwt",
            variant="minimal_valid",
            filename="seed_jwt_valid.txt",
            payload=jwt_valid.encode("ascii"),
            description="Valid 3-part HS256 JWT",
        ),
        FormatSeed(
            format_name="jwt",
            variant="boundary_length",
            filename="seed_jwt_none.txt",
            payload=jwt_none.encode("ascii"),
            description="JWT with alg:none edge case",
        ),
        FormatSeed(
            format_name="jwt",
            variant="corrupted_checksum",
            filename="seed_jwt_bad_padding.txt",
            payload=jwt_bad_padding.encode("ascii"),
            description="JWT with malformed base64url padding",
        ),
    ]


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def _build_http_seeds() -> list[FormatSeed]:
    """Generate valid HTTP request plus boundary variants."""
    # Valid GET request
    http_valid = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    # Chunked transfer-encoding variant
    http_chunked = (
        b"POST /upload HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"4\r\n"
        b"test\r\n"
        b"0\r\n"
        b"\r\n"
    )

    # Oversized header count variant (50 headers)
    headers = [b"X-Header-%d: value%d\r\n" % (i, i) for i in range(50)]
    http_oversized = (
        b"GET / HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        + b"".join(headers)
        + b"\r\n"
    )

    return [
        FormatSeed(
            format_name="http",
            variant="minimal_valid",
            filename="seed_http_valid.txt",
            payload=http_valid,
            description="Valid HTTP/1.1 GET request",
        ),
        FormatSeed(
            format_name="http",
            variant="boundary_length",
            filename="seed_http_chunked.txt",
            payload=http_chunked,
            description="HTTP request with chunked transfer-encoding",
        ),
        FormatSeed(
            format_name="http",
            variant="corrupted_checksum",
            filename="seed_http_oversized.txt",
            payload=http_oversized,
            description="HTTP request with 50 oversized headers",
        ),
    ]


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def _build_dns_seeds() -> list[FormatSeed]:
    """Generate valid DNS query plus boundary variants."""
    # Valid RFC 1035 DNS query: 12-byte header + question
    # Header: ID=0x1234, flags=0x0100 (RD), QD=1, AN=0, NS=0, AR=0
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)  # QTYPE A, QCLASS IN
    dns_valid = header + question

    # Compression-pointer loop boundary packet
    dns_pointer = header + b"\xc0\x0c"

    # Truncated question (only 4 bytes of question section)
    dns_truncated = header + b"\x07exam"

    return [
        FormatSeed(
            format_name="dns",
            variant="minimal_valid",
            filename="seed_dns_valid.bin",
            payload=dns_valid,
            description="Valid RFC 1035 DNS query for example.com",
        ),
        FormatSeed(
            format_name="dns",
            variant="boundary_length",
            filename="seed_dns_pointer.bin",
            payload=dns_pointer,
            description="DNS with compression-pointer loop boundary",
        ),
        FormatSeed(
            format_name="dns",
            variant="truncated_header",
            filename="seed_dns_truncated.bin",
            payload=dns_truncated,
            description="DNS with truncated question section",
        ),
    ]


# ---------------------------------------------------------------------------
# Protobuf
# ---------------------------------------------------------------------------

def _build_protobuf_seeds() -> list[FormatSeed]:
    """Generate valid protobuf wire-format message plus boundary variants."""
    # Valid: varint field 1, length-delimited field 2, fixed64 field 3
    # Field 1 (varint): tag = (1 << 3) | 0 = 0x08, value = 15
    field1 = b"\x08\x0f"
    # Field 2 (length-delimited): tag = (2 << 3) | 2 = 0x12, len=5, "hello"
    field2 = b"\x12\x05hello"
    # Field 3 (fixed64): tag = (3 << 3) | 1 = 0x19, 8-byte value
    field3 = b"\x19" + struct.pack("<Q", 0x0102030405060708)
    protobuf_valid = field1 + field2 + field3

    # Max 10-byte varint (field 1, value = 2^64 - 1)
    max_varint = b"\x08" + b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"
    protobuf_max_varint = max_varint

    # Length-overflow field (field 2 with length = 0xFFFFFFFF)
    protobuf_len_overflow = b"\x12\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01" + b"\x00" * 10

    return [
        FormatSeed(
            format_name="protobuf",
            variant="minimal_valid",
            filename="seed_protobuf_valid.bin",
            payload=protobuf_valid,
            description="Valid protobuf with varint, length-delimited, fixed64 fields",
        ),
        FormatSeed(
            format_name="protobuf",
            variant="boundary_length",
            filename="seed_protobuf_max_varint.bin",
            payload=protobuf_max_varint,
            description="Protobuf with max 10-byte varint",
        ),
        FormatSeed(
            format_name="protobuf",
            variant="corrupted_checksum",
            filename="seed_protobuf_len_overflow.bin",
            payload=protobuf_len_overflow,
            description="Protobuf with length-overflow field",
        ),
    ]


# ---------------------------------------------------------------------------
# CBOR
# ---------------------------------------------------------------------------

def _build_cbor_seeds() -> list[FormatSeed]:
    """Generate valid CBOR map plus boundary variants."""
    # Valid RFC 8949 CBOR map: {"a": 1, "b": [2, 3]}
    # \xa2 = map(2), \x61a = text(1) "a", \x01 = 1, \x61b = text(1) "b", \x82 = array(2), \x02 = 2, \x03 = 3
    cbor_valid = b"\xa2\x61a\x01\x61b\x82\x02\x03"

    # Indefinite-length array: \x9f (indefinite array) + items + \xff (break)
    cbor_indefinite = b"\x9f\x01\x02\x03\xff"

    # Truncated major-type-3 string: \x65 (text(5)) but only 3 bytes follow
    cbor_truncated = b"\x65abc"

    return [
        FormatSeed(
            format_name="cbor",
            variant="minimal_valid",
            filename="seed_cbor_valid.bin",
            payload=cbor_valid,
            description="Valid CBOR map {a:1, b:[2,3]}",
        ),
        FormatSeed(
            format_name="cbor",
            variant="boundary_length",
            filename="seed_cbor_indefinite.bin",
            payload=cbor_indefinite,
            description="CBOR indefinite-length array",
        ),
        FormatSeed(
            format_name="cbor",
            variant="truncated_header",
            filename="seed_cbor_truncated.bin",
            payload=cbor_truncated,
            description="CBOR with truncated major-type-3 string",
        ),
    ]


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

def _build_tls_seeds() -> list[FormatSeed]:
    """Generate minimal TLS 1.2 ClientHello plus boundary variants."""
    # Minimal TLS 1.2 ClientHello record
    # Record header: type=0x16 (handshake), version=0x0301, length
    # Handshake: type=0x01 (ClientHello), version=0x0303, random(32),
    #   session_id_len=0, cipher_suites_len=2, cipher_suite=0x002f,
    #   compression_methods_len=1, compression_method=0x00
    random_bytes = bytes(range(32))
    cipher_suites = struct.pack(">H", 0x002F)  # TLS_RSA_WITH_AES_128_CBC_SHA
    compression = b"\x00"
    handshake_body = (
        b"\x01"  # ClientHello
        + b"\x03\x03"  # TLS 1.2
        + random_bytes
        + b"\x00"  # session_id length 0
        + struct.pack(">H", len(cipher_suites))
        + cipher_suites
        + b"\x01"  # compression methods length
        + compression
    )
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake_body)) + handshake_body
    tls_valid = record

    # Mismatched record length (length field says 100 but body is shorter)
    tls_mismatch = b"\x16\x03\x01" + struct.pack(">H", 100) + handshake_body

    # Empty cipher list
    empty_cipher_handshake = (
        b"\x01"
        + b"\x03\x03"
        + random_bytes
        + b"\x00"
        + struct.pack(">H", 0)  # cipher_suites length 0
        + b"\x01"
        + compression
    )
    tls_empty_cipher = b"\x16\x03\x01" + struct.pack(">H", len(empty_cipher_handshake)) + empty_cipher_handshake

    return [
        FormatSeed(
            format_name="tls",
            variant="minimal_valid",
            filename="seed_tls_valid.bin",
            payload=tls_valid,
            description="Minimal TLS 1.2 ClientHello record",
        ),
        FormatSeed(
            format_name="tls",
            variant="boundary_length",
            filename="seed_tls_mismatch.bin",
            payload=tls_mismatch,
            description="TLS record with mismatched length field",
        ),
        FormatSeed(
            format_name="tls",
            variant="corrupted_checksum",
            filename="seed_tls_empty_cipher.bin",
            payload=tls_empty_cipher,
            description="TLS ClientHello with empty cipher list",
        ),
    ]


# ---------------------------------------------------------------------------
# Seed generation dispatcher
# ---------------------------------------------------------------------------

_SEED_BUILDERS: dict[SeedFormat, list[FormatSeed]] = {}


def _get_seeds_for_format(format_name: SeedFormat) -> list[FormatSeed]:
    """Get or lazily build seeds for a given format."""
    if format_name not in _SEED_BUILDERS:
        if format_name == "png":
            _SEED_BUILDERS[format_name] = _build_png_seeds()
        elif format_name == "zip":
            _SEED_BUILDERS[format_name] = _build_zip_seeds()
        elif format_name == "tar":
            _SEED_BUILDERS[format_name] = _build_tar_seeds()
        elif format_name == "elf":
            _SEED_BUILDERS[format_name] = _build_elf_seeds()
        elif format_name == "pdf":
            _SEED_BUILDERS[format_name] = _build_pdf_seeds()
        elif format_name == "sqlite":
            _SEED_BUILDERS[format_name] = _build_sqlite_seeds()
        elif format_name == "jwt":
            _SEED_BUILDERS[format_name] = _build_jwt_seeds()
        elif format_name == "http":
            _SEED_BUILDERS[format_name] = _build_http_seeds()
        elif format_name == "dns":
            _SEED_BUILDERS[format_name] = _build_dns_seeds()
        elif format_name == "protobuf":
            _SEED_BUILDERS[format_name] = _build_protobuf_seeds()
        elif format_name == "cbor":
            _SEED_BUILDERS[format_name] = _build_cbor_seeds()
        elif format_name == "tls":
            _SEED_BUILDERS[format_name] = _build_tls_seeds()
        else:
            raise ValueError(f"Unknown format: {format_name}")
    return _SEED_BUILDERS[format_name]


def generate_format_seeds(format_name: SeedFormat) -> list[FormatSeed]:
    """Generate at least 3 seeds for the given format (1 valid + 2 boundary)."""
    return _get_seeds_for_format(format_name)


# ---------------------------------------------------------------------------
# Project scanning
# ---------------------------------------------------------------------------

_FORMAT_CLUES: dict[SeedFormat, list[str]] = {
    "png": ["IHDR", "PNG", ".png"],
    "zip": ["ZipFile", "zipfile", ".zip"],
    "tar": ["ustar", "tarfile", ".tar"],
    "elf": ["ELF", ".elf"],
    "pdf": ["PDF", ".pdf"],
    "sqlite": ["sqlite", "SQLite", ".db", ".sqlite"],
    "jwt": ["jwt", "JWT", "Bearer", "HS256"],
    "http": ["HTTP/1.1", "http", "Host:"],
    "dns": ["DNS", "QTYPE", "dns"],
    "protobuf": ["protobuf", "proto", ".proto"],
    "cbor": ["cbor", "CBOR", ".cbor"],
    "tls": ["ClientHello", "TLS", "tls"],
}


def detect_formats_for_project(source_root: Path, *, max_files: int = 200) -> list[SeedFormat]:
    """Statically scan source files for format clues and return matching formats."""
    detected: set[SeedFormat] = set()
    files_scanned = 0

    for path in sorted(source_root.rglob("*")):
        if files_scanned >= max_files:
            break
        if not path.is_file():
            continue
        files_scanned += 1
        try:
            content = path.read_bytes()
        except (OSError, PermissionError):
            continue
        text = content.decode("utf-8", errors="replace")
        for fmt, clues in _FORMAT_CLUES.items():
            if any(clue in text for clue in clues):
                detected.add(fmt)

    return [f for f in _ALL_FORMATS if f in detected]


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def export_format_seeds(formats: list[SeedFormat], out_dir: Path) -> list[Path]:
    """Safely write all seeds to out_dir, returning list of written paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for fmt in formats:
        seeds = generate_format_seeds(fmt)
        for seed in seeds:
            target = out_dir / seed.filename
            # Safety check: ensure target is within out_dir
            try:
                target.resolve().relative_to(out_dir.resolve())
            except ValueError:
                continue
            target.write_bytes(seed.payload)
            written.append(target)

    return written
