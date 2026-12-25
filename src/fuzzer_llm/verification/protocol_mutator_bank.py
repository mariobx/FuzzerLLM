"""Structured protocol corpus & stateful sequence bank for network/wire fuzzing.

This module generates deterministic, offline protocol seeds for fuzzing various
network protocols. All seeds are designed to include valid minimal cases, valid
rich/multi-frame cases, and malformed boundary cases that stress protocol parsers.

The module is pure stdlib, fully offline, and deterministic. It performs only
linear-time string operations with no backtracking regexes, making it safe for
processing large inputs.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "ProtocolKind",
    "ProtocolSeed",
    "ProtocolBundle",
    "list_supported_protocols",
    "generate_protocol_bundle",
    "detect_protocols_from_source",
    "write_protocol_corpus",
]

ProtocolKind = Literal["http1", "jsonrpc", "resp", "dns", "mqtt", "http2", "websocket"]


@dataclass(frozen=True)
class ProtocolSeed:
    """A single protocol seed with metadata."""

    protocol: ProtocolKind
    name: str
    description: str
    payload: bytes
    is_malformed_boundary: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert to a dictionary representation."""
        return {
            "protocol": self.protocol,
            "name": self.name,
            "description": self.description,
            "payload_hex": self.payload.hex(),
            "size_bytes": len(self.payload),
            "is_malformed_boundary": self.is_malformed_boundary,
        }


@dataclass(frozen=True)
class ProtocolBundle:
    """A bundle of protocol seeds with dictionary and stateful sequence."""

    protocol: ProtocolKind
    seeds: list[ProtocolSeed]
    dictionary_tokens: list[str]
    stateful_sequence: list[bytes]

    def to_dict(self) -> dict[str, Any]:
        """Convert to a dictionary representation."""
        return {
            "protocol": self.protocol,
            "seeds": [seed.to_dict() for seed in self.seeds],
            "dictionary_tokens": self.dictionary_tokens,
            "stateful_sequence": [seq.hex() for seq in self.stateful_sequence],
            "seed_count": len(self.seeds),
            "dictionary_size": len(self.dictionary_tokens),
        }


def _escape_libfuzzer_token(token: str) -> str:
    """Escape a token for safe inclusion in a libFuzzer dictionary file."""
    if token.isprintable() and "\n" not in token and "\r" not in token:
        return token
    escaped = []
    for char in token:
        code = ord(char)
        if code < 32 or code > 126 or char in ("\n", "\r"):
            escaped.append(f"\\x{code:02x}")
        else:
            escaped.append(char)
    return "".join(escaped)


def _build_http1_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build HTTP/1.1 protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid minimal GET request
    seeds.append(ProtocolSeed(
        "http1",
        "valid_get",
        "Minimal valid HTTP/1.1 GET request",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        False,
    ))

    # Valid POST with Content-Length
    seeds.append(ProtocolSeed(
        "http1",
        "valid_post_cl",
        "Valid HTTP/1.1 POST request with Content-Length",
        b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nHello World",
        False,
    ))

    # Chunked transfer encoding
    seeds.append(ProtocolSeed(
        "http1",
        "chunked_request",
        "HTTP/1.1 request with chunked transfer encoding",
        b"POST /stream HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        False,
    ))

    # CL-TE header smuggling boundary
    seeds.append(ProtocolSeed(
        "http1",
        "cl_te_smuggling",
        "CL-TE header smuggling boundary with both Transfer-Encoding and Content-Length",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
        True,
    ))

    # Huge Content-Length
    seeds.append(ProtocolSeed(
        "http1",
        "huge_content_length",
        "Request with huge Content-Length value",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 999999999\r\n\r\ntiny",
        True,
    ))

    # Negative Content-Length
    seeds.append(ProtocolSeed(
        "http1",
        "negative_content_length",
        "Request with negative Content-Length",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\ndata",
        True,
    ))

    # Malformed request target
    seeds.append(ProtocolSeed(
        "http1",
        "malformed_request_target",
        "Request with malformed request target",
        b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n",
        True,
    ))

    dictionary_tokens = [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH",
        "HTTP/1.1", "Content-Length", "Transfer-Encoding", "chunked",
        "Host:", "User-Agent:", "Accept:", "Content-Type:",
    ]

    stateful_sequence = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_jsonrpc_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build JSON-RPC 2.0 protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid JSON-RPC 2.0 request
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "valid_request",
        "Valid JSON-RPC 2.0 request",
        b'{"jsonrpc": "2.0", "id": 1, "method": "add", "params": [2, 3]}',
        False,
    ))

    # Batch request
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "batch_request",
        "Valid JSON-RPC 2.0 batch request",
        b'[{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "id": 2, "method": "version"}]',
        False,
    ))

    # Deeply nested params
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "deeply_nested",
        "Request with deeply nested params",
        b'{"jsonrpc": "2.0", "id": 1, "method": "test", "params": [[[[[[[[[[[]]]]]]]]]]]}',
        False,
    ))

    # Negative id
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "negative_id",
        "Request with negative id",
        b'{"jsonrpc": "2.0", "id": -1, "method": "test", "params": []}',
        True,
    ))

    # String id
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "string_id",
        "Request with string id",
        b'{"jsonrpc": "2.0", "id": "abc", "method": "test", "params": []}',
        True,
    ))

    # Null id
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "null_id",
        "Request with null id",
        b'{"jsonrpc": "2.0", "id": null, "method": "test", "params": []}',
        True,
    ))

    # Invalid version
    seeds.append(ProtocolSeed(
        "jsonrpc",
        "invalid_version",
        "Request with invalid version boundary",
        b'{"jsonrpc": "1.0", "id": 1, "method": "test", "params": []}',
        True,
    ))

    dictionary_tokens = [
        "jsonrpc", "2.0", "method", "params", "id", "result", "error",
        "ping", "version", "add", "notify",
    ]

    stateful_sequence = [
        b'{"jsonrpc": "2.0", "id": 1, "method": "ping"}',
        b'{"jsonrpc": "2.0", "id": 1, "result": null}',
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_resp_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build Redis RESP2 protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid RESP2 array
    seeds.append(ProtocolSeed(
        "resp",
        "valid_get",
        "Valid RESP2 GET command",
        b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n",
        False,
    ))

    # Multi-command pipeline
    seeds.append(ProtocolSeed(
        "resp",
        "pipeline",
        "Multi-command pipeline",
        b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n",
        False,
    ))

    # Negative bulk length
    seeds.append(ProtocolSeed(
        "resp",
        "negative_bulk",
        "RESP2 with negative bulk length",
        b"$-1\r\n$-999999\r\n",
        True,
    ))

    # Mismatched array count
    seeds.append(ProtocolSeed(
        "resp",
        "mismatched_array",
        "RESP2 with mismatched array count",
        b"*3\r\n$3\r\nGET\r\n$3\r\nkey\r\n",
        True,
    ))

    # Integer overflow length
    seeds.append(ProtocolSeed(
        "resp",
        "integer_overflow",
        "RESP2 with integer overflow length",
        b"*999999999\r\n$3\r\nGET\r\n$3\r\nkey\r\n",
        True,
    ))

    dictionary_tokens = [
        "GET", "SET", "DEL", "INCR", "LPUSH", "RPUSH", "HSET", "MGET",
        "PING", "ECHO", "SUBSCRIBE", "UNSUBSCRIBE",
    ]

    stateful_sequence = [
        b"*1\r\n$4\r\nPING\r\n",
        b"+PONG\r\n",
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_dns_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build DNS protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid DNS A query
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"\x07example\x03com\x00"
    qtype = struct.pack(">HH", 1, 1)  # A record, IN class
    seeds.append(ProtocolSeed(
        "dns",
        "valid_a_query",
        "Valid RFC 1035 DNS A query packet",
        header + qname + qtype,
        False,
    ))

    # Multi-question packet
    header = struct.pack(">HHHHHH", 0x5678, 0x0100, 2, 0, 0, 0)
    qname1 = b"\x07example\x03com\x00"
    qname2 = b"\x03foo\x07example\x03com\x00"
    qtype1 = struct.pack(">HH", 1, 1)
    qtype2 = struct.pack(">HH", 1, 1)
    seeds.append(ProtocolSeed(
        "dns",
        "multi_question",
        "DNS packet with multiple questions",
        header + qname1 + qtype1 + qname2 + qtype2,
        False,
    ))

    # Compression pointer loop
    header = struct.pack(">HHHHHH", 0x9abc, 0x0100, 1, 0, 0, 0)
    qname = b"\xc0\x0c"  # Self-referential pointer
    qtype = struct.pack(">HH", 1, 1)
    seeds.append(ProtocolSeed(
        "dns",
        "pointer_loop",
        "DNS packet with compression pointer loop",
        header + qname + qtype,
        True,
    ))

    # Truncated label length
    header = struct.pack(">HHHHHH", 0xdef0, 0x0100, 1, 0, 0, 0)
    qname = b"\x3f\x01\x02"  # Label length 63 but only 2 bytes follow
    qtype = struct.pack(">HH", 1, 1)
    seeds.append(ProtocolSeed(
        "dns",
        "truncated_label",
        "DNS packet with truncated label length",
        header + qname + qtype,
        True,
    ))

    dictionary_tokens = [
        "example", "com", "org", "net", "IN", "A", "AAAA", "MX", "NS", "CNAME",
    ]

    stateful_sequence = [
        header + qname + qtype,
        struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + qname + qtype,
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_mqtt_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build MQTT 3.1.1 protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid CONNECT packet
    protocol_name = b"MQTT"
    protocol_name_len = struct.pack(">H", len(protocol_name))
    connect_payload = (
        protocol_name_len + protocol_name +
        bytes([4, 0x42]) +  # Protocol level 4, connect flags
        struct.pack(">H", 60) +  # Keep alive
        struct.pack(">H", 0)  # Client identifier length
    )
    connect_packet = bytes([0x10]) + bytes([len(connect_payload)]) + connect_payload
    seeds.append(ProtocolSeed(
        "mqtt",
        "valid_connect",
        "Valid MQTT 3.1.1 CONNECT packet",
        connect_packet,
        False,
    ))

    # PUBLISH packet
    topic = b"test/topic"
    topic_len = struct.pack(">H", len(topic))
    publish_payload = b"Hello"
    publish_packet = bytes([0x30]) + bytes([10 + len(publish_payload)]) + topic_len + topic + publish_payload
    seeds.append(ProtocolSeed(
        "mqtt",
        "valid_publish",
        "Valid MQTT PUBLISH packet",
        publish_packet,
        False,
    ))

    # Malformed remaining length
    seeds.append(ProtocolSeed(
        "mqtt",
        "malformed_remaining_length",
        "MQTT with malformed variable-length remaining length",
        bytes([0x10, 0xff, 0xff, 0xff, 0xff]),
        True,
    ))

    # Zero-length topic
    topic_len = struct.pack(">H", 0)
    publish_packet = bytes([0x30]) + bytes([2 + 0]) + topic_len
    seeds.append(ProtocolSeed(
        "mqtt",
        "zero_length_topic",
        "MQTT PUBLISH with zero-length topic",
        publish_packet,
        True,
    ))

    # Invalid QoS 3
    topic = b"test"
    topic_len = struct.pack(">H", len(topic))
    publish_packet = bytes([0x36]) + bytes([2 + 0]) + topic_len  # QoS 3 is invalid
    seeds.append(ProtocolSeed(
        "mqtt",
        "invalid_qos",
        "MQTT PUBLISH with invalid QoS 3",
        publish_packet,
        True,
    ))

    dictionary_tokens = [
        "MQTT", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "SUBSCRIBE",
        "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT",
    ]

    stateful_sequence = [
        connect_packet,
        bytes([0x20, 0x02]) + bytes([0x00, 0x00]),  # CONNACK
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_http2_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build HTTP/2 protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Client connection preface
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    # SETTINGS frame (empty)
    settings_frame = (
        struct.pack(">I", 0) +  # Length (0)
        bytes([0x04]) +  # Type: SETTINGS
        bytes([0x00]) +  # Flags
        struct.pack(">I", 0)  # Stream ID
    )
    seeds.append(ProtocolSeed(
        "http2",
        "connection_preface",
        "HTTP/2 client connection preface with SETTINGS frame",
        preface + settings_frame,
        False,
    ))

    # HEADERS + DATA frame pair
    headers_frame = (
        struct.pack(">I", 5) +  # Length
        bytes([0x01]) +  # Type: HEADERS
        bytes([0x05]) +  # Flags: END_STREAM | END_HEADERS
        struct.pack(">I", 1) +  # Stream ID
        b":method: GET"  # Header block fragment
    )
    data_frame = (
        struct.pack(">I", 5) +  # Length
        bytes([0x00]) +  # Type: DATA
        bytes([0x01]) +  # Flags: END_STREAM
        struct.pack(">I", 1) +  # Stream ID
        b"Hello"  # Data
    )
    seeds.append(ProtocolSeed(
        "http2",
        "headers_data",
        "HTTP/2 HEADERS and DATA frame pair",
        headers_frame + data_frame,
        False,
    ))

    # Zero stream ID HEADERS
    headers_frame = (
        struct.pack(">I", 5) +  # Length
        bytes([0x01]) +  # Type: HEADERS
        bytes([0x05]) +  # Flags
        struct.pack(">I", 0) +  # Zero stream ID
        b":method: GET"  # Header block fragment
    )
    seeds.append(ProtocolSeed(
        "http2",
        "zero_stream_id",
        "HTTP/2 HEADERS frame with zero stream ID",
        headers_frame,
        True,
    ))

    # Oversized frame length
    oversized_frame = (
        struct.pack(">I", 0xFFFFFF) +  # Oversized length
        bytes([0x00]) +  # Type: DATA
        bytes([0x00]) +  # Flags
        struct.pack(">I", 1)  # Stream ID
    )
    seeds.append(ProtocolSeed(
        "http2",
        "oversized_frame",
        "HTTP/2 frame with oversized length",
        oversized_frame,
        True,
    ))

    # CONTINUATION flood
    continuation_flood = b""
    for _ in range(100):
        continuation_flood += (
            struct.pack(">I", 4) +  # Length
            bytes([0x09]) +  # Type: CONTINUATION
            bytes([0x00]) +  # Flags
            struct.pack(">I", 1) +  # Stream ID
            b"test"  # Data
        )
    seeds.append(ProtocolSeed(
        "http2",
        "continuation_flood",
        "HTTP/2 CONTINUATION frame flood",
        continuation_flood,
        True,
    ))

    dictionary_tokens = [
        "PRI * HTTP/2.0", "SETTINGS", "HEADERS", "DATA", "RST_STREAM",
        "WINDOW_UPDATE", "CONTINUATION", "PRIORITY", "PING", "GOAWAY",
    ]

    stateful_sequence = [
        preface + settings_frame,
        struct.pack(">I", 0) + bytes([0x08]) + bytes([0x00]) + struct.pack(">I", 0),  # PING
    ]

    return seeds, dictionary_tokens, stateful_sequence


def _build_websocket_seeds() -> tuple[list[ProtocolSeed], list[str], list[bytes]]:
    """Build WebSocket protocol seeds."""
    seeds: list[ProtocolSeed] = []

    # Valid masked client text frame
    mask_key = bytes([0x37, 0xfa, 0x2f, 0x3c])
    payload = b"Hi"
    masked_payload = bytes([payload[i] ^ mask_key[i % 4] for i in range(len(payload))])
    frame = bytes([0x81, 0x80 | len(payload)]) + mask_key + masked_payload
    seeds.append(ProtocolSeed(
        "websocket",
        "valid_masked_text",
        "Valid masked WebSocket client text frame",
        frame,
        False,
    ))

    # Fragmented continuation sequence
    frame1 = bytes([0x01, 0x02]) + b"Hel"  # Continuation, not final
    frame2 = bytes([0x82, 0x01]) + b"lo"  # Final continuation
    seeds.append(ProtocolSeed(
        "websocket",
        "fragmented",
        "WebSocket fragmented continuation sequence",
        frame1 + frame2,
        False,
    ))

    # Unmasked with RSV bit set
    frame = bytes([0xf1, 0x02]) + b"Hi"  # RSV1 set, unmasked
    seeds.append(ProtocolSeed(
        "websocket",
        "rsv_bit_set",
        "WebSocket frame with RSV bit set and unmasked",
        frame,
        True,
    ))

    # 64-bit extended payload length overflow
    frame = bytes([0x82, 0x7f]) + struct.pack(">Q", 0xFFFFFFFFFFFFFFFF)  # Invalid length
    seeds.append(ProtocolSeed(
        "websocket",
        "length_overflow",
        "WebSocket frame with 64-bit payload length overflow",
        frame,
        True,
    ))

    dictionary_tokens = [
        "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Accept",
        "Upgrade", "Connection", "GET", "POST", "text/frame",
    ]

    stateful_sequence = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n",
        bytes([0x81, 0x05]) + b"Hello",  # Server sends text frame
    ]

    return seeds, dictionary_tokens, stateful_sequence


_PROTOCOL_BUILDERS = {
    "http1": _build_http1_seeds,
    "jsonrpc": _build_jsonrpc_seeds,
    "resp": _build_resp_seeds,
    "dns": _build_dns_seeds,
    "mqtt": _build_mqtt_seeds,
    "http2": _build_http2_seeds,
    "websocket": _build_websocket_seeds,
}


def list_supported_protocols() -> list[ProtocolKind]:
    """Return a list of all supported protocol kinds."""
    return list(_PROTOCOL_BUILDERS.keys())


def generate_protocol_bundle(protocol: str) -> ProtocolBundle:
    """Generate a protocol bundle for the given protocol (case-insensitive).

    Args:
        protocol: The protocol name (case-insensitive).

    Returns:
        A ProtocolBundle containing seeds, dictionary tokens, and stateful sequence.

    Raises:
        ValueError: If the protocol is not supported.
    """
    key = protocol.lower()
    if key not in _PROTOCOL_BUILDERS:
        raise ValueError(f"Unknown protocol: {protocol!r}")

    seeds, dictionary_tokens, stateful_sequence = _PROTOCOL_BUILDERS[key]()
    return ProtocolBundle(key, seeds, dictionary_tokens, stateful_sequence)


def detect_protocols_from_source(source_text: str) -> list[ProtocolKind]:
    """Detect protocols from source text using linear-time string checks.

    Scans for protocol keywords and headers without using backtracking regexes.

    Args:
        source_text: The source code or text to scan.

    Returns:
        A list of detected protocol kinds.
    """
    detected: list[ProtocolKind] = []

    # HTTP/1.1 detection
    if "HTTP/1.1" in source_text or "HTTP/1.0" in source_text:
        detected.append("http1")

    # JSON-RPC detection
    if "jsonrpc" in source_text.lower():
        detected.append("jsonrpc")

    # RESP (Redis) detection
    if "RESP" in source_text.upper() or "REDIS" in source_text.upper() or ("\r\n$" in source_text and source_text.lstrip().startswith("*")):
        detected.append("resp")

    # DNS detection
    if "DNS" in source_text.upper() or "QTYPE" in source_text.upper() or ":53" in source_text or "/53" in source_text or "port 53" in source_text.lower():
        detected.append("dns")

    # MQTT detection
    if "MQTT" in source_text.upper() or "CONNACK" in source_text.upper():
        detected.append("mqtt")

    # HTTP/2 detection
    if "PRI * HTTP/2.0" in source_text:
        detected.append("http2")

    # WebSocket detection
    if "Sec-WebSocket" in source_text:
        detected.append("websocket")

    return detected


def write_protocol_corpus(
    protocols: list[str],
    out_dir: Path,
    *,
    write_dict: bool = True,
) -> dict[str, Any]:
    """Write a deterministic protocol corpus to disk.

    Args:
        protocols: List of protocol names to generate.
        out_dir: Output directory to create and write to.
        write_dict: Whether to write the protocols.dict file.

    Returns:
        A summary dictionary with corpus information.
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    files: list[str] = []
    seed_count = 0
    dict_path: Path | None = None

    if write_dict:
        all_tokens: list[str] = []
        seen: set[str] = set()
        for protocol in protocols:
            bundle = generate_protocol_bundle(protocol)
            for token in bundle.dictionary_tokens:
                if token not in seen:
                    seen.add(token)
                    all_tokens.append(token)

        dict_filename = "protocols.dict"
        dict_path = out_dir / dict_filename

        lines = []
        for token in all_tokens:
            escaped = _escape_libfuzzer_token(token)
            lines.append(f'"{escaped}"')

        dict_path.write_text("\n".join(lines) + "\n")
        files.append(str(dict_path))

    for protocol in protocols:
        bundle = generate_protocol_bundle(protocol)

        for idx, seed in enumerate(bundle.seeds):
            filename = f"{protocol}_{idx:02d}_{seed.name}.bin"
            filepath = out_dir / filename
            filepath.write_bytes(seed.payload)
            files.append(str(filepath))
            seed_count += 1

    return {
        "protocols": list(protocols),
        "seed_count": seed_count,
        "dict_path": str(dict_path) if dict_path else None,
        "files": files,
    }
