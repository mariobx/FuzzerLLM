"""Z3 BitVec SMT solver for M482 branch predicates.

Provides real SMT solving of branch predicates (magic bytes, string prefixes,
bitmasks, xor masks, integer equalities, range bounds, linear sums) using
``z3-solver`` when available.  Falls back to an algebraic solver callable when
Z3 is not installed or cannot resolve the constraints (e.g. contradictory
predicates that make the solver UNSAT).

The generated ``SolvedSeed`` objects always carry a ``solver_backend`` of
``"z3"`` for Z3-derived solutions and ``"algebraic"`` for fallback solutions.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - type-only import
    from fuzzer_llm.verification.branch_solver import BranchPredicate, SolvedSeed


def _encode_magic(magic: Any) -> bytes:
    """Normalise a magic value (bytes or str) into raw bytes."""
    if isinstance(magic, bytes):
        return magic
    if isinstance(magic, bytearray):
        return bytes(magic)
    if isinstance(magic, str):
        try:
            return magic.encode("latin-1")
        except UnicodeEncodeError:
            return magic.encode("utf-8")
    return b""


def _required_buf_len(predicates: list[BranchPredicate]) -> int:
    """Compute the minimum buffer length implied by all predicate offsets."""
    max_len = 1
    for p in predicates:
        params = getattr(p, "parameters", None) or {}
        kind = getattr(p, "kind", "")
        offset = int(params.get("offset", 0) or 0)

        if kind == "magic_bytes":
            raw = _encode_magic(params.get("magic", b""))
            max_len = max(max_len, offset + len(raw))
        elif kind == "string_prefix":
            prefix = params.get("prefix", "")
            prefix_bytes = (
                prefix.encode("utf-8") if isinstance(prefix, str) else _encode_magic(prefix)
            )
            max_len = max(max_len, offset + len(prefix_bytes))
        elif kind in ("bitmask", "xor_mask"):
            max_len = max(max_len, offset + 1)
        elif kind == "equality_int":
            value = int(params.get("value", 0) or 0)
            width = 1 if value <= 0xFF else 4
            max_len = max(max_len, offset + width)
        elif kind == "range_bound":
            max_len = max(max_len, offset + 1)
        elif kind == "length_bound":
            mn = int(params.get("min_len", 0) or 0)
            mx = int(params.get("max_len", 0) or 0)
            max_len = max(max_len, mn, mx)
        elif kind == "linear_sum" or kind == "crc32_check":
            max_len = max(max_len, offset + 4)
        else:
            max_len = max(max_len, offset + 1)

    return max_len


def _add_magic(
    solver: Any,
    z3: Any,
    bv: list[Any],
    params: dict[str, Any],
    magic_occupied: set[int],
) -> None:
    offset = int(params.get("offset", 0) or 0)
    raw = _encode_magic(params.get("magic", b""))
    for k, byte_val in enumerate(raw):
        idx = offset + k
        if 0 <= idx < len(bv):
            solver.add(bv[idx] == byte_val)
            magic_occupied.add(idx)


def _add_string_prefix(
    solver: Any,
    bv: list[Any],
    params: dict[str, Any],
    magic_occupied: set[int],
) -> None:
    offset = int(params.get("offset", 0) or 0)
    prefix = params.get("prefix", "")
    raw = prefix.encode("utf-8") if isinstance(prefix, str) else _encode_magic(prefix)
    for k, byte_val in enumerate(raw):
        idx = offset + k
        if 0 <= idx < len(bv):
            solver.add(bv[idx] == byte_val)
            magic_occupied.add(idx)


def _add_bitmask(solver: Any, bv: list[Any], params: dict[str, Any]) -> None:
    offset = int(params.get("offset", 0) or 0)
    if offset < 0 or offset >= len(bv):
        return
    mask = int(params.get("mask", 0)) & 0xFF
    target = int(params.get("target", 0)) & 0xFF
    solver.add((bv[offset] & mask) == target)


def _add_xor_mask(solver: Any, bv: list[Any], params: dict[str, Any]) -> None:
    offset = int(params.get("offset", 0) or 0)
    if offset < 0 or offset >= len(bv):
        return
    if "mask" in params and "target" in params:
        mask = int(params["mask"]) & 0xFF
        target = int(params["target"]) & 0xFF
        solver.add((bv[offset] ^ mask) == target)
    elif "solved" in params:
        solved = int(params["solved"]) & 0xFF
        solver.add(bv[offset] == solved)


def _add_equality_int(
    z3: Any,
    solver: Any,
    bv: list[Any],
    params: dict[str, Any],
    magic_occupied: set[int],
) -> None:
    offset = int(params.get("offset", 0) or 0)
    val = int(params.get("value", 0) or 0)
    if val <= 0xFF:
        if offset in magic_occupied and offset == 0:
            return
        if 0 <= offset < len(bv):
            solver.add(bv[offset] == val)
    else:
        if any(idx in magic_occupied for idx in range(offset, offset + 4)):
            return
        if offset + 4 > len(bv):
            return
        concat = z3.Concat(bv[offset + 3], bv[offset + 2], bv[offset + 1], bv[offset])
        solver.add(concat == (val & 0xFFFFFFFF))


def _add_range_bound(z3: Any, solver: Any, bv: list[Any], params: dict[str, Any]) -> None:
    offset = int(params.get("offset", 0) or 0)
    if offset < 0 or offset >= len(bv):
        return
    if "min" in params and params["min"] is not None:
        solver.add(z3.UGE(bv[offset], int(params["min"]) & 0xFF))
    if "max" in params and params["max"] is not None:
        solver.add(z3.ULE(bv[offset], int(params["max"]) & 0xFF))


def _add_linear_sum(
    z3: Any, solver: Any, bv: list[Any], params: dict[str, Any], magic_occupied: set[int]
) -> None:
    start = int(params.get("offset", 0) or 0)
    target_sum = int(params.get("target_sum", params.get("target", 0)) or 0)
    for idx in range(start, len(bv)):
        if idx in magic_occupied:
            start = idx + 1
            break
    if start + 4 > len(bv):
        return
    concat = z3.Concat(bv[start + 3], bv[start + 2], bv[start + 1], bv[start])
    solver.add(concat == (target_sum & 0xFFFFFFFF))


def _dedupe_seeds(seeds: list[SolvedSeed]) -> list[SolvedSeed]:
    seen: set[bytes] = set()
    unique: list[SolvedSeed] = []
    for seed in seeds:
        payload = getattr(seed, "payload", b"")
        if payload in seen:
            continue
        seen.add(payload)
        unique.append(seed)
    return unique


def _make_seed(payload: bytes, notes: str, backend: str, origin: Any) -> SolvedSeed:
    from fuzzer_llm.verification.branch_solver import SolvedSeed as _SolvedSeed

    name = "z3_smt_primary" if backend == "z3" else "algebraic_fallback"
    if isinstance(origin, _SolvedSeed):
        satisfied_predicates = list(origin.satisfied_predicates)
        name = origin.name
    else:
        satisfied_predicates = [p.expression for p in origin]
    return _SolvedSeed(
        name=name,
        payload=payload,
        satisfied_predicates=satisfied_predicates,
        solver_backend=backend,
        notes=notes,
    )


def solve_predicates_z3(
    predicates: list[BranchPredicate],
    *,
    timeout_ms: int = 2000,
    max_bytes: int = 64,
    algebraic_fallback_fn: Callable[[list[BranchPredicate]], list[SolvedSeed]] | None = None,
) -> list[SolvedSeed]:
    """Solve branch predicates using Z3 BitVec SMT; fall back when needed."""
    try:
        import z3  # type: ignore[import-not-found]
    except ImportError:
        if algebraic_fallback_fn is not None:
            return algebraic_fallback_fn(predicates)
        return []

    if not predicates:
        return []

    buf_len = max(1, min(_required_buf_len(predicates), max_bytes))
    bv = [z3.BitVec(f"b_{i}", 8) for i in range(buf_len)]
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)

    magic_occupied: set[int] = set()
    for p in predicates:
        params = getattr(p, "parameters", None) or {}
        kind = getattr(p, "kind", "")
        if kind == "magic_bytes":
            _add_magic(solver, z3, bv, params, magic_occupied)
        elif kind == "string_prefix":
            _add_string_prefix(solver, bv, params, magic_occupied)
        elif kind == "bitmask":
            _add_bitmask(solver, bv, params)
        elif kind == "xor_mask":
            _add_xor_mask(solver, bv, params)
        elif kind == "equality_int":
            _add_equality_int(z3, solver, bv, params, magic_occupied)
        elif kind == "range_bound":
            _add_range_bound(z3, solver, bv, params)
        elif kind == "linear_sum":
            _add_linear_sum(z3, solver, bv, params, magic_occupied)

    status = solver.check()

    if status != z3.sat:
        fallback_seeds: list[SolvedSeed] = []
        if algebraic_fallback_fn is not None:
            fallback_seeds = list(algebraic_fallback_fn(predicates) or [])
        suffix = f" (Z3 {status})"
        adjusted: list[SolvedSeed] = []
        for seed in fallback_seeds:
            seed_backend = getattr(seed, "solver_backend", "algebraic")
            if seed_backend == "z3":
                seed_backend = "algebraic"
            notes = getattr(seed, "notes", "") or ""
            adjusted.append(
                _make_seed(
                    payload=getattr(seed, "payload", b""),
                    notes=notes + suffix,
                    backend=seed_backend,
                    origin=seed,
                )
            )
        return _dedupe_seeds(adjusted)

    model = solver.model()
    base_payload = bytes(
        model.evaluate(b, model_completion=True).as_long() & 0xFF for b in bv
    )

    notes = f"Solved via Z3 BitVec SMT (timeout_ms={timeout_ms})"
    base_seed = _make_seed(
        payload=base_payload, notes=notes, backend="z3", origin=predicates
    )
    seeds: list[SolvedSeed] = [base_seed]

    if any(getattr(p, "kind", "") == "crc32_check" for p in predicates):
        crc = zlib.crc32(base_payload) & 0xFFFFFFFF
        le_seed = _make_seed(
            payload=base_payload + struct.pack("<I", crc),
            notes=notes + " [crc32 LE]",
            backend="z3",
            origin=predicates,
        )
        be_seed = _make_seed(
            payload=base_payload + struct.pack(">I", crc),
            notes=notes + " [crc32 BE]",
            backend="z3",
            origin=predicates,
        )
        seeds = [le_seed, be_seed, base_seed]

    if algebraic_fallback_fn is not None:
        extra = list(algebraic_fallback_fn(predicates) or [])
        seeds.extend(extra)

    return _dedupe_seeds(seeds)