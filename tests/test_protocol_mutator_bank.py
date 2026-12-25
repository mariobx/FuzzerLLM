"""Tests for ``fuzzer_llm.verification.protocol_mutator_bank``.

These tests exercise the real protocol seed bank without mocking: they verify
that every supported protocol exposes valid and malformed seed payloads, that
source detection works for each protocol family, and that corpus/dict writing
produces valid, non-empty artifacts.
"""

from __future__ import annotations

import json
import time

import pytest

from fuzzer_llm.verification.dict_optimizer import parse_fuzz_dict
from fuzzer_llm.verification.protocol_mutator_bank import (
    ProtocolBundle,
    ProtocolKind,
    ProtocolSeed,
    detect_protocols_from_source,
    generate_protocol_bundle,
    list_supported_protocols,
    write_protocol_corpus,
)

ALL_SEVEN_PROTOCOLS: list[ProtocolKind] = [
    "http1",
    "jsonrpc",
    "resp",
    "dns",
    "mqtt",
    "http2",
    "websocket",
]


def test_all_seven_protocols_have_valid_and_malformed_seeds() -> None:
    supported = list_supported_protocols()

    # Exactly the seven documented protocol kinds are supported.
    assert set(supported) == set(ALL_SEVEN_PROTOCOLS)
    assert len(supported) == 7

    for protocol in supported:
        bundle = generate_protocol_bundle(protocol)

        assert isinstance(bundle, ProtocolBundle)
        assert bundle.protocol == protocol

        # At least four seeds per protocol.
        assert len(bundle.seeds) >= 4

        # Every seed carries a non-empty payload and is a proper seed.
        for seed in bundle.seeds:
            assert isinstance(seed, ProtocolSeed)
            assert seed.protocol == protocol
            assert seed.name
            assert seed.description
            assert isinstance(seed.payload, bytes)
            assert len(seed.payload) > 0
            # Both valid and malformed boundaries must be represented.
            assert isinstance(seed.is_malformed_boundary, bool)

        # At least one valid and one malformed seed must exist.
        valid_seeds = [s for s in bundle.seeds if not s.is_malformed_boundary]
        malformed_seeds = [s for s in bundle.seeds if s.is_malformed_boundary]
        assert valid_seeds, f"{protocol} missing valid seeds"
        assert malformed_seeds, f"{protocol} missing malformed seeds"

        # Dictionary and stateful sequence must be populated.
        assert bundle.dictionary_tokens, f"{protocol} has empty dictionary"
        assert all(tok for tok in bundle.dictionary_tokens), f"{protocol} has empty token"
        assert bundle.stateful_sequence, f"{protocol} has empty stateful sequence"
        assert all(isinstance(chunk, bytes) for chunk in bundle.stateful_sequence)
        assert all(len(chunk) > 0 for chunk in bundle.stateful_sequence)

        # to_dict() must be JSON-serializable for both the bundle and seeds.
        bundle_dict = bundle.to_dict()
        json.dumps(bundle_dict)

        for seed in bundle.seeds:
            seed_dict = seed.to_dict()
            json.dumps(seed_dict)

    # Unknown protocol must raise ValueError.
    with pytest.raises(ValueError):
        generate_protocol_bundle("does-not-exist")


def test_detect_protocols_from_source_and_redos_safety() -> None:
    # HTTP/1.1
    assert "http1" in detect_protocols_from_source(
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    # JSON-RPC
    assert "jsonrpc" in detect_protocols_from_source(
        '{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []}'
    )
    # WebSocket
    assert "websocket" in detect_protocols_from_source(
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw=="
    )
    # DNS
    assert "dns" in detect_protocols_from_source(
        "DNS query for example.com A record over UDP port 53"
    )
    # MQTT
    assert "mqtt" in detect_protocols_from_source(
        "MQTT CONNECT packet with clean session and keep alive 60 seconds"
    )
    # HTTP/2
    assert "http2" in detect_protocols_from_source(
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    )
    # RESP
    assert "resp" in detect_protocols_from_source(
        "*3\r\n$3\r\nSET\r\n$5\r\nmykey\r\n$3\r\nval\r\n"
    )

    # Adversarial input: a 60KB line of repeated HTTP/ markers with NUL bytes.
    adversarial = ("HTTP/" + "\x00" * 100) * 600  # ~60KB
    assert len(adversarial) >= 60_000

    start = time.perf_counter()
    result = detect_protocols_from_source(adversarial)
    elapsed = time.perf_counter() - start

    assert isinstance(result, list)
    assert elapsed < 0.5


def test_write_protocol_corpus_and_dict(tmp_path) -> None:
    protocols = ["http1", "dns", "websocket"]
    result = write_protocol_corpus(protocols, tmp_path)

    # The returned report references the requested protocols.
    assert result["protocols"] == protocols

    # Every .bin file exists and is non-empty.
    bin_files = list(tmp_path.glob("*.bin"))
    assert len(bin_files) == 15  # 3 protocols * 5 seeds each

    for bin_file in bin_files:
        assert bin_file.stat().st_size > 0

    # protocols.dict must exist and validate with zero invalid lines.
    dict_path = tmp_path / "protocols.dict"
    assert dict_path.exists()

    text = dict_path.read_text(encoding="utf-8")
    tokens, invalid_count = parse_fuzz_dict(text)

    assert invalid_count == 0
    assert tokens  # at least one valid token rendered


def test_write_protocol_corpus_unknown_raises(tmp_path) -> None:
    with pytest.raises(ValueError):
        write_protocol_corpus(["bogus"], tmp_path)
