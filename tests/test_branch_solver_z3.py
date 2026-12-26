"""Tests for M482 – real z3-solver BitVec SMT backend in branch_solver."""

from __future__ import annotations

import zlib

import pytest

from fuzzer_llm.verification.branch_solver import (
    BranchPredicate,
    solve_predicates_to_seeds,
)

# ---------------------------------------------------------------------------
# 1. Z3 solves coupled bitmask-XOR and magic
# ---------------------------------------------------------------------------


def test_z3_solves_coupled_bitmask_xor_and_magic() -> None:
    """Construct predicates with magic, bitmask, xor_mask, length_bound;
    solve with z3 and verify all constraints are satisfied."""
    preds: list[BranchPredicate] = [
        BranchPredicate(
            kind="magic_bytes",
            source_line=1,
            expression="magic_bytes",
            variable="buf",
            parameters={"offset": 0, "magic": "Z3OK"},
        ),
        BranchPredicate(
            kind="bitmask",
            source_line=2,
            expression="bitmask",
            variable="buf",
            parameters={"offset": 4, "mask": 0x0F, "target": 0x0A},
        ),
        BranchPredicate(
            kind="xor_mask",
            source_line=3,
            expression="xor_mask",
            variable="buf",
            parameters={"offset": 5, "mask": 0x55, "target": 0x33},
        ),
        BranchPredicate(
            kind="length_bound",
            source_line=4,
            expression="length_bound",
            variable="buf",
            parameters={"min_len": 12, "max_len": 32},
        ),
    ]

    seeds = solve_predicates_to_seeds(preds, prefer_z3=True, timeout_ms=2000)

    assert seeds, "Expected at least one seed"
    assert seeds[0].solver_backend == "z3"

    payload = seeds[0].payload
    # Magic bytes at offset 0
    assert payload[:4] == b"Z3OK"
    # Bitmask at offset 4: payload[4] & 0x0F == 0x0A
    assert (payload[4] & 0x0F) == 0x0A
    # XOR mask at offset 5: payload[5] ^ 0x55 == 0x33
    assert (payload[5] ^ 0x55) == 0x33
    # Length bound
    assert 12 <= len(payload) <= 32


# ---------------------------------------------------------------------------
# 2. Z3 CRC32 trailer valid
# ---------------------------------------------------------------------------


def test_z3_crc32_trailer_valid() -> None:
    """Construct magic_bytes + crc32_check predicates, solve with z3, and
    verify the trailing 4 bytes are a valid CRC32 of the preceding payload."""
    preds: list[BranchPredicate] = [
        BranchPredicate(
            kind="magic_bytes",
            source_line=1,
            expression="magic_bytes",
            variable="buf",
            parameters={"offset": 0, "magic": "CRCT"},
        ),
        BranchPredicate(
            kind="crc32_check",
            source_line=2,
            expression="crc32_check",
            variable="buf",
            parameters={"offset": 4},
        ),
    ]

    seeds = solve_predicates_to_seeds(preds, prefer_z3=True, timeout_ms=2000)

    assert seeds, "Expected at least one seed"
    assert seeds[0].solver_backend == "z3"

    payload = seeds[0].payload
    assert len(payload) >= 8  # magic (4) + crc (4)

    data = payload[:-4]
    crc_trailer = payload[-4:]

    # Check LE and BE
    crc_val = zlib.crc32(data) & 0xFFFFFFFF
    crc_le = int.from_bytes(crc_trailer, "little")
    crc_be = int.from_bytes(crc_trailer, "big")

    assert crc_val in (crc_le, crc_be), (
        f"CRC trailer mismatch. trailer={crc_trailer.hex()}, "
        f"expected_val={crc_val:#010x}, le={crc_le:#010x}, be={crc_be:#010x}"
    )


# ---------------------------------------------------------------------------
# 3. Fallback to algebraic when z3 unavailable
# ---------------------------------------------------------------------------


def test_fallback_to_algebraic_when_z3_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Monkeypatch _try_import_z3 to return False, then verify every seed
    reports solver_backend == 'algebraic'."""
    import fuzzer_llm.verification.branch_solver as bs_module

    monkeypatch.setattr(
        bs_module,
        "_try_import_z3",
        lambda: False,
    )

    preds: list[BranchPredicate] = [
        BranchPredicate(
            kind="magic_bytes",
            source_line=1,
            expression="magic_bytes",
            variable="buf",
            parameters={"offset": 0, "magic": "FBAL"},
        ),
        BranchPredicate(
            kind="bitmask",
            source_line=2,
            expression="bitmask",
            variable="buf",
            parameters={"offset": 4, "mask": 0xF0, "target": 0x30},
        ),
        BranchPredicate(
            kind="length_bound",
            source_line=3,
            expression="length_bound",
            variable="buf",
            parameters={"min_len": 8, "max_len": 16},
        ),
    ]

    seeds = solve_predicates_to_seeds(preds, prefer_z3=True, timeout_ms=2000)

    assert seeds, "Expected at least one seed even with algebraic fallback"
    for seed in seeds:
        assert seed.solver_backend == "algebraic", (
            f"Expected 'algebraic' backend but got '{seed.solver_backend}'"
        )


# ---------------------------------------------------------------------------
# 4. Z3 UNSAT falls back honestly
# ---------------------------------------------------------------------------


def test_z3_unsat_falls_back_honestly() -> None:
    """Pass contradictory predicates (two different magic_bytes at offset 0).
    Verify solve_predicates_to_seeds does not crash and does not claim z3
    satisfaction if the problem is UNSAT."""
    preds: list[BranchPredicate] = [
        BranchPredicate(
            kind="magic_bytes",
            source_line=1,
            expression="magic_bytes",
            variable="buf",
            parameters={"offset": 0, "magic": "AAAA"},
        ),
        BranchPredicate(
            kind="magic_bytes",
            source_line=2,
            expression="magic_bytes",
            variable="buf",
            parameters={"offset": 0, "magic": "BBBB"},
        ),
    ]

    # Should not crash
    seeds = solve_predicates_to_seeds(preds, prefer_z3=True, timeout_ms=2000)

    # If seeds are returned, they should not falsely claim z3
    # satisfaction if the problem is genuinely UNSAT.
    if seeds:
        for seed in seeds:
            assert seed.solver_backend != "z3", (
                f"Solver falsely claimed z3 backend for UNSAT problem: {seed.solver_backend}"
            )