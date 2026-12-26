"""Offline unit tests for Wave G M532 parser/protocol boundary detector."""

from __future__ import annotations

import pytest

from fuzzer_llm.ingestion.parser_boundary import (
    BoundarySignal,
    boundary_roi_bonus,
    detect_parser_boundaries,
)

RUST_FIXTURE = """
let len = u32::from_be_bytes(buf[0..4].try_into().unwrap());
if memcmp(&buf[4..8], MAGIC) != 0 { return Err(BadMagic); }
let msg: Msg = serde_json::from_slice(&buf[8..]).unwrap();
"""

C_FIXTURE = """
uint32_t len = ntohl(hdr.len);
if (memcmp(buf, MAGIC, 4) != 0) return -1;
msg = parse_msg(buf + 8, len);
"""

PYTHON_FIXTURE = """
length, = struct.unpack(">I", data[:4])
if not data[4:].startswith(b"MAGIC"):
    raise ValueError("bad magic")
payload = json.loads(data[4:])
"""


@pytest.mark.parametrize(
    "source,language",
    [
        (RUST_FIXTURE, "rust"),
        (C_FIXTURE, "c"),
        (PYTHON_FIXTURE, "python"),
    ],
)
def test_fixtures_yield_multiple_kinds_and_high_bonus(source: str, language: str) -> None:
    signals = detect_parser_boundaries(source, language=language)
    kinds = {s.kind for s in signals}
    assert {"length_prefix", "framing_magic"} <= kinds
    assert len(kinds) >= 3  # length_prefix, framing_magic, deserialization/other
    bonus, tags = boundary_roi_bonus(signals)
    assert bonus >= 6.0
    assert tags == sorted(kinds)
    assert len(tags) == len(set(tags))


def test_pure_arithmetic_helper_yields_zero_signals_and_bonus() -> None:
    source = "def add(a, b): return a + b"
    signals = detect_parser_boundaries(source, language="python")
    assert signals == []
    bonus, tags = boundary_roi_bonus(signals)
    assert bonus == 0.0
    assert tags == []


def test_bonus_strictly_capped_at_max_bonus() -> None:
    signals = detect_parser_boundaries(RUST_FIXTURE, language="rust")
    assert signals
    for cap in (0.5, 1.0, 3.25, 20.0):
        bonus, tags = boundary_roi_bonus(signals, max_bonus=cap)
        assert 0.0 < bonus <= cap
        assert bonus == pytest.approx(min(cap, bonus))
    # very small cap must clamp strictly to it
    tiny, _ = boundary_roi_bonus(signals, max_bonus=0.01)
    assert tiny <= 0.01
    # non-positive cap yields zero
    zero, ztags = boundary_roi_bonus(signals, max_bonus=0.0)
    assert zero == 0.0 and ztags == []


def test_tags_sorted_and_deduplicated() -> None:
    dupes = [
        BoundarySignal("text_tokenizer", 1, 1.2, "split("),
        BoundarySignal("length_prefix", 2, 2.2, "from_be_bytes"),
        BoundarySignal("length_prefix", 3, 2.2, "from_le_bytes"),
        BoundarySignal("framing_magic", 4, 2.0, "memcmp"),
        BoundarySignal("deserialization", 5, 2.2, "serde_json"),
        BoundarySignal("framing_magic", 6, 2.0, "startswith"),
    ]
    bonus, tags = boundary_roi_bonus(dupes, max_bonus=20.0)
    assert tags == sorted(set(tags)) == sorted(tags)
    assert tags == ["deserialization", "framing_magic", "length_prefix", "text_tokenizer"]
    assert bonus > 0.0


@pytest.mark.parametrize(
    "hostile",
    [
        "",
        None,
        "\x00\x01\x02memcmp\x00startswith\x00json.loads",
        "memcmp " * 4000,
        "eval(" * 50000,
        "serde_json::from_slice(\ud800\udfff\udc00)",
        "\ud800",
        "\udfff" * 100,
        "from_be_bytes\ud800memcmp\udfffstartswith",
        "A" * 250_000,
    ],
)
def test_hostile_inputs_never_raise(hostile) -> None:
    signals = detect_parser_boundaries(hostile, language="c")
    assert isinstance(signals, list)
    bonus, tags = boundary_roi_bonus(signals, max_bonus=5.0)
    assert 0.0 <= bonus <= 5.0
    assert tags == sorted(set(tags))


def test_bonus_never_raises_on_malformed_signal_objects() -> None:
    junk = [None, object(), BoundarySignal("", 0, 1.0, ""), BoundarySignal("x", 1, -5.0, "")]
    bonus, tags = boundary_roi_bonus(junk, max_bonus=10.0)
    assert 0.0 <= bonus <= 10.0
    assert tags == ["x"]
    assert tags == sorted(set(tags))