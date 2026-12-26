"""Tests for src/fuzzer_llm/harness_synthesis/boundary_seed_gen.py."""

import time

from fuzzer_llm.harness_synthesis.boundary_seed_gen import (
    BoundaryConstraint,
    extract_constraints,
    synthesize_boundary_seeds,
)


def test_extract_hex_magic():
    src = "uint32_t magic = 0xDEADBEEF;"
    cons = extract_constraints(src, "c")
    assert any(c.kind == "hex_magic" and c.value == "0xDEADBEEF" for c in cons)


def test_extract_length_guard():
    src = "if (len == 128) { return 1; }"
    cons = extract_constraints(src, "rust")
    assert any(c.kind == "length_guard" and c.value == "128" for c in cons)


def test_extract_case_literal():
    src = "switch (x) { case 42: break; }"
    cons = extract_constraints(src, "c")
    assert any(c.kind == "case_literal" and c.value == "42" for c in cons)


def test_extract_int_cmp():
    src = "if (count != 7) { abort(); }"
    cons = extract_constraints(src, "c")
    assert any(c.kind == "int_cmp" and c.value == "7" for c in cons)


def test_extract_ascii_literal():
    src = 'if (strcmp(buf, "secret") == 0) { ok(); }'
    cons = extract_constraints(src, "c")
    assert any(c.kind == "ascii_literal" and c.value == "secret" for c in cons)


def test_synthesize_emits_base_and_edge_seeds():
    cons = [
        BoundaryConstraint("hex_magic", "0xFF00", "1", "c"),
        BoundaryConstraint("int_cmp", "100", "2", "c"),
        BoundaryConstraint("ascii_literal", "hi", "3", "c"),
    ]
    seeds = synthesize_boundary_seeds(cons, max_seeds=64)
    assert b"" in seeds
    assert b"\x00" in seeds
    assert b"\xff\xff\xff\xff" in seeds
    assert b"\xff\x00" in seeds and b"\x00\xff" in seeds
    assert b"hi" in seeds
    assert all(isinstance(s, bytes) for s in seeds)
    assert len(seeds) == len(set(seeds))  # deduplicated


def test_synthesize_respects_max_seeds():
    cons = [BoundaryConstraint("int_cmp", str(i), str(i), "c") for i in range(100)]
    seeds = synthesize_boundary_seeds(cons, max_seeds=10)
    assert len(seeds) == 10


def test_synthesize_deterministic():
    cons = [
        BoundaryConstraint("int_cmp", "50", "1", "c"),
        BoundaryConstraint("int_cmp", "99", "2", "c"),
    ]
    assert synthesize_boundary_seeds(cons) == synthesize_boundary_seeds(cons)


def test_synthesize_v1_v1_neighbors():
    cons = [BoundaryConstraint("int_cmp", "100", "1", "c")]
    seeds = synthesize_boundary_seeds(cons)
    assert b"c\x00\x00\x00" in seeds and b"d\x00\x00\x00" in seeds and b"e\x00\x00\x00" in seeds


def test_empty_and_non_string_inputs():
    assert extract_constraints("") == []
    assert extract_constraints(None) == []  # type: ignore[arg-type]
    assert extract_constraints(123) == []  # type: ignore[arg-type]
    assert synthesize_boundary_seeds([]) == [b"", b"\x00", b"\xff\xff\xff\xff"]


def test_redos_guard_completes_quickly():
    start = time.perf_counter()
    cons = extract_constraints("A" * 200_000, "c")
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
    assert isinstance(cons, list)