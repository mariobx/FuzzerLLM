import json

from fuzzer_llm.verification.i2s_mutator import (
    CmpPair,
    apply_i2s_mutations,
    parse_cmp_trace,
)


def test_parse_cmp_trace_jsonl_hex_and_int_width():
    raw = "\n".join(
        [
            json.dumps({"lhs": "414243", "rhs": "444546", "kind": "memcmp"}),
            json.dumps({"lhs": 0x1234, "rhs": 0x5678, "width": 2}),
            "41420000:41430000",
            "",
            "not a trace line",
            "zz:zz",
            json.dumps({"lhs": "4", "rhs": "44"}),
            "\ud800 lone surrogate",
        ]
    )
    pairs = parse_cmp_trace(raw)
    assert len(pairs) == 3
    assert pairs[0].lhs == b"ABC"
    assert pairs[0].rhs == b"DEF"
    assert pairs[0].kind == "memcmp"
    assert pairs[1].lhs == (0x1234).to_bytes(2, "little")
    assert pairs[1].rhs == (0x5678).to_bytes(2, "little")
    assert pairs[1].width == 2
    assert pairs[2].lhs == b"AB\x00\x00"
    assert pairs[2].rhs == b"AC\x00\x00"


def test_parse_cmp_trace_skips_garbage_and_lone_surrogates():
    raw = "\n".join(
        [
            json.dumps({"lhs": "00", "rhs": "01"}),
            json.dumps({"lhs": "zz", "rhs": "01"}),
            json.dumps({"lhs": 1, "rhs": 2, "width": 3}),
            json.dumps({"lhs": True, "rhs": 2, "width": 1}),
            json.dumps([1, 2, 3]),
            "{bad json",
            "\ud800",
            "   ",
            "deadbeef",
        ]
    )
    pairs = parse_cmp_trace(raw)
    assert len(pairs) == 1
    assert pairs[0].lhs == b"\x00"
    assert pairs[0].rhs == b"\x01"


def test_apply_i2s_mutations_magic_header():
    seed = b"xxFUZZyy"
    pairs = [CmpPair(lhs=b"FUZZ", rhs=b"PNG\r", kind="memcmp")]
    out = apply_i2s_mutations(seed, pairs)
    assert b"xxPNG\ryy" in out
    assert seed not in out


def test_integer_equality_and_boundary_flips_le_be():
    seed = b"\x00\x2a\x00\x00"
    lhs = (0x0000_2A00).to_bytes(4, "little")
    rhs = (0x0000_2B00).to_bytes(4, "little")
    pairs = [CmpPair(lhs=lhs, rhs=rhs, width=4, kind="icmp")]
    out = apply_i2s_mutations(seed, pairs)
    assert seed not in out
    # Equality replacements for the matched lhs encoding (LE and BE).
    assert rhs in out
    assert rhs[::-1] in out
    # ±1 boundary flips around the RHS value, in both byte orders.
    for val in (0x2AFF, 0x2B01):
        assert val.to_bytes(4, "little") in out
        assert val.to_bytes(4, "big") in out


def test_integer_boundary_flips_for_rhs_match():
    seed = b"\x00\x2b\x00\x00"
    lhs = (0x0000_2A00).to_bytes(4, "little")
    rhs = (0x0000_2B00).to_bytes(4, "little")
    pairs = [CmpPair(lhs=lhs, rhs=rhs, width=4, kind="icmp")]
    out = apply_i2s_mutations(seed, pairs)
    assert seed not in out
    assert lhs in out
    assert lhs[::-1] in out
    for val in (0x29FF, 0x2A01):
        assert val.to_bytes(4, "little") in out
        assert val.to_bytes(4, "big") in out


def test_apply_i2s_mutations_dedup_and_max_out():
    seed = b"aaaa"
    pairs = [
        CmpPair(lhs=b"aa", rhs=b"bb"),
        CmpPair(lhs=b"aaaa", rhs=b"bbbb"),
    ]
    out = apply_i2s_mutations(seed, pairs, max_out=3)
    assert len(out) <= 3
    assert len(out) == len(set(out))
    assert seed not in out
    assert all(isinstance(x, bytes) for x in out)
    out2 = apply_i2s_mutations(seed, pairs, max_out=1)
    assert len(out2) == 1
    assert out2[0] != seed