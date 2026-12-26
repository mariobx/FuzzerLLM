from pathlib import Path

import pytest

from fuzzer_llm.target_ingestion.protocol_sniffer import (
    recommend_strategy,
    sniff_bytes,
    sniff_corpus_dir,
)


@pytest.mark.parametrize(
    ("payload", "protocol"),
    [
        (b"\x7fELF\x02\x01\x01\x00", "elf"),
        (b"\x00asm\x01\x00\x00\x00", "wasm"),
        (b"\x89PNG\r\n\x1a\n" + b"\x00" * 8, "png"),
        (b"PK\x03\x04" + b"\x00" * 20, "zip"),
        (b"%PDF-1.7\n1 0 obj", "pdf"),
        (b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", "http"),
        (b'<?xml version="1.0"?><root/>', "xml"),
        (b'{"key": [1, 2, 3]}', "json"),
        (b"SELECT * FROM users WHERE id = 1;", "sql"),
    ],
)
def test_magic_headers_are_detected_confidently(payload: bytes, protocol: str) -> None:
    detection = sniff_bytes(payload)

    assert detection.protocol == protocol
    assert detection.confidence > 0.5
    assert detection.magic_hex
    assert detection.recommended_grammar
    assert detection.recommended_mutators
    assert detection.to_dict()["protocol"] == protocol


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"ordinary plain text\n", "plain_text"),
        (b"\x00\x01\x02\x03\xff\xfe", "raw_binary"),
        (b"\x00\xff" * 32, "raw_binary"),
        (b"", "plain_text"),
    ],
)
def test_fallbacks_handle_text_binary_and_empty(payload: bytes, expected: str) -> None:
    detection = sniff_bytes(payload)

    assert detection.protocol == expected
    assert 0.0 <= detection.confidence <= 1.0
    assert detection.recommended_grammar
    assert detection.recommended_mutators


def test_sniff_corpus_dir_tallies_mixed_seeds(tmp_path: Path) -> None:
    seeds = {
        "01_elf": b"\x7fELF\x02\x01",
        "02_elf_copy": b"\x7fELF\x01\x01",
        "03_png": b"\x89PNG\r\n\x1a\n",
        "04_json": b'{"answer": 42}',
        "05_text": b"a perfectly ordinary seed\n",
        "06_binary": b"\x00\xff\x00\xfe\x00\x80",
    }
    for name, content in seeds.items():
        (tmp_path / name).write_bytes(content)
    (tmp_path / "directory").mkdir()

    counts = sniff_corpus_dir(tmp_path)

    assert counts == {"elf": 2, "json": 1, "plain_text": 1, "png": 1, "raw_binary": 1}
    assert list(counts) == sorted(counts)


def test_sniff_corpus_dir_missing_directory_returns_empty(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"

    assert sniff_corpus_dir(missing) == {}


@pytest.mark.parametrize(
    "payload",
    [b"\x7fELF\x02\x01\x01\x00", b"POST / HTTP/1.1\r\n\r\nbody", b""],
)
def test_recommend_strategy_shape_and_types(payload: bytes) -> None:
    strategy = recommend_strategy(payload)

    assert strategy["protocol"]
    assert isinstance(strategy["grammar"], str) and strategy["grammar"]
    assert isinstance(strategy["enable_i2s"], bool)
    assert isinstance(strategy["mutators"], list) and strategy["mutators"]
    assert all(isinstance(mutator, str) for mutator in strategy["mutators"])
    assert strategy["enable_i2s"] == ("i2s" in strategy["mutators"])