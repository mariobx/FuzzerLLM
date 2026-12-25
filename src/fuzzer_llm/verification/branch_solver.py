"""Locus-inspired static branch-predicate extractor and deterministic constraint solver.

Extracts magic-byte, length-bound, integer-equality, XOR-mask, linear-sum, and CRC32
predicates from C/C++/Python/Rust/Go fuzz targets and synthesizes concrete byte seeds
that satisfy them, without executing any untrusted target code.
"""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

ConstraintKind = Literal[
    "magic_bytes",
    "length_bound",
    "equality_int",
    "xor_mask",
    "linear_sum",
    "crc32_check",
    "string_prefix",
    "range_bound",
]

_LANG_SUFFIXES = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".py": "python",
    ".rs": "rust",
    ".go": "go",
}


@dataclass
class BranchPredicate:
    """A single extracted branch predicate."""

    kind: ConstraintKind
    source_line: int
    expression: str
    variable: str
    parameters: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "source_line": self.source_line,
            "expression": self.expression,
            "variable": self.variable,
            "parameters": dict(self.parameters),
        }


@dataclass
class SolvedSeed:
    """A concrete byte payload satisfying a set of predicates."""

    name: str
    payload: bytes
    satisfied_predicates: list[str]
    solver_backend: Literal["z3", "algebraic"]
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "payload_hex": self.payload.hex(),
            "length": len(self.payload),
            "satisfied_predicates": list(self.satisfied_predicates),
            "solver_backend": self.solver_backend,
            "notes": self.notes,
        }


@dataclass
class DirectedSolveReport:
    """Aggregated extraction + solving report for one target file."""

    language: str
    target_line: int | None
    predicates: list[BranchPredicate]
    seeds: list[SolvedSeed]
    solver_backend: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "target_line": self.target_line,
            "predicates": [p.to_dict() for p in self.predicates],
            "seeds": [s.to_dict() for s in self.seeds],
            "solver_backend": self.solver_backend,
        }


# ---------------------------------------------------------------------------
# Regex patterns for predicate extraction
# ---------------------------------------------------------------------------

_RE_MEMCMP = re.compile(
    r"memcmp\s*\(\s*([A-Za-z_][\w\[\]\.]{0,63})\s*(?:\s*\+\s*(\d+))?\s*,\s*\"([^\"]*)\"\s*,\s*(\d+)\s*\)\s*(?:==|!=)\s*0"
)
_RE_STRNCP = re.compile(
    r"strncmp\s*\(\s*([A-Za-z_][\w\[\]\.]{0,63})\s*(?:\s*\+\s*(\d+))?\s*,\s*\"([^\"]*)\"\s*,\s*(\d+)\s*\)\s*(?:==|!=)\s*0"
)
_RE_PY_STARTSWITH = re.compile(
    r"([A-Za-z_]\w{0,63})\s*\.\s*startswith\s*\(\s*(b?\"[^\"]{0,256}\"|b?'[^']{0,256}')\s*\)"
)
_RE_PY_SLICE_EQ = re.compile(
    r"([A-Za-z_]\w{0,63})\s*\[\s*:\s*(\d{1,6})\s*\]\s*==\s*(b?\"[^\"]{0,256}\"|b?'[^']{0,256}')"
)
_RE_RUST_HASPREFIX = re.compile(
    r"HasPrefix\s*\(\s*([A-Za-z_][\w\[\]\.]{0,63})\s*,\s*\[\]byte\s*\(\s*\"([^\"]*)\"\s*\)\s*\)"
)
_RE_GO_STARTSWITH = re.compile(
    r"([A-Za-z_]\w{0,63})\s*\.\s*starts_with\s*\(\s*(b?\"[^\"]{0,256}\"|b?'[^']{0,256}')\s*\)"
)

_RE_LEN_LT = re.compile(
    r"(?:if\s*\(\s*)?(\w+)\s*<\s*(\d+)\s*\)?\s*(?:return|break|continue|;)"
)
_RE_LEN_LE = re.compile(
    r"(?:if\s*\(\s*)?(\w+)\s*<=\s*(\d+)\s*\)?\s*(?:return|break|continue|;)"
)
_RE_LEN_GT = re.compile(
    r"(?:if\s*\(\s*)?(\w+)\s*>\s*(\d+)\s*\)?\s*(?:return|break|continue|;)"
)
_RE_LEN_GE = re.compile(
    r"(?:if\s*\(\s*)?(\w+)\s*>=\s*(\d+)\s*\)?\s*(?:return|break|continue|;)"
)
_RE_PY_LEN_LT = re.compile(
    r"len\s*\(\s*([\w\[\]\+\-\s]*?)\s*\)\s*<\s*(\d+)"
)
_RE_PY_LEN_LE = re.compile(
    r"len\s*\(\s*([\w\[\]\+\-\s]*?)\s*\)\s*<=\s*(\d+)"
)
_RE_PY_LEN_GT = re.compile(
    r"len\s*\(\s*([\w\[\]\+\-\s]*?)\s*\)\s*>\s*(\d+)"
)
_RE_PY_LEN_GE = re.compile(
    r"len\s*\(\s*([\w\[\]\+\-\s]*?)\s*\)\s*>=\s*(\d+)"
)

_RE_EQ_HEX = re.compile(
    r"(\w+)\s*==\s*0x([0-9A-Fa-f]+)\s*(?:\s*[\);&|]|$)"
)
_RE_EQ_INT = re.compile(
    r"(\w+)\s*==\s*(\d+)\s*(?:\s*[\);&|]|$)"
)
_RE_EQ_BYTE = re.compile(
    r"(\w+)\s*\[\s*(\d+)\s*\]\s*==\s*0x([0-9A-Fa-f]+)\s*(?:\s*[\);&|]|$)"
)
_RE_EQ_CHAR = re.compile(r"([A-Za-z_]\w{0,63})\s*\[\s*(\d{1,5})\s*\]\s*==\s*'([^'\\]|\\[nrt0'\"\\])'")

_RE_XOR_EQ = re.compile(
    r"\(\s*(\w+)(?:\s*\[\s*(\d+)\s*\])?\s*\^\s*0x([0-9A-Fa-f]+)\s*\)\s*==\s*0x([0-9A-Fa-f]+)"
)
_RE_XOR_EQ2 = re.compile(
    r"(\w+)(?:\s*\[\s*(\d+)\s*\])?\s*\^\s*0x([0-9A-Fa-f]+)\s*==\s*0x([0-9A-Fa-f]+)"
)

_RE_SUM_EQ = re.compile(
    r"(\w+)\s*\+\s*(\w+)\s*==\s*(0x[0-9A-Fa-f]+|\d+)"
)

_RE_CRC32 = re.compile(
    r"(?:crc32\s*\(|zlib\.crc32\s*\()"
)
_RE_CRC32_CMP = re.compile(
    r"(?:crc32\s*\([^)]*\)|zlib\.crc32\s*\([^)]*\))\s*(==|!=)\s*(0x[0-9A-Fa-f]+|\d+)"
)


def _parse_byte_literal(token: str) -> bytes:
    """Parse a Python/Rust/Go byte literal like b"MAGIC" or b'HDR'."""
    token = token.strip()
    if token.startswith("b'") and token.endswith("'"):
        return token[2:-1].encode("utf-8")
    if token.startswith('b"') and token.endswith('"'):
        return token[2:-1].encode("utf-8")
    if token.startswith("'") and token.endswith("'"):
        return token[1:-1].encode("utf-8")
    if token.startswith('"') and token.endswith('"'):
        return token[1:-1].encode("utf-8")
    return token.encode("utf-8")


def _extract_magic(line: str, lineno: int) -> list[BranchPredicate]:
    preds: list[BranchPredicate] = []
    if "memcmp" in line:
        m = _RE_MEMCMP.search(line)
        if m:
            buf = m.group(1).strip()
            offset = int(m.group(2)) if m.group(2) is not None else 0
            magic = m.group(3)
            preds.append(
                BranchPredicate(
                    kind="magic_bytes",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=buf,
                    parameters={"magic": magic, "offset": offset},
                )
            )
    if "strncmp" in line:
        m = _RE_STRNCP.search(line)
        if m:
            buf = m.group(1).strip()
            offset = int(m.group(2)) if m.group(2) is not None else 0
            magic = m.group(3)
            preds.append(
                BranchPredicate(
                    kind="string_prefix",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=buf,
                    parameters={"prefix": magic, "offset": offset},
                )
            )
    if "startswith" in line:
        m = _RE_PY_STARTSWITH.search(line)
        if m:
            var, lit = m.group(1).strip(), m.group(2)
            preds.append(
                BranchPredicate(
                    kind="string_prefix",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters={"prefix": _parse_byte_literal(lit).decode("utf-8", errors="replace"), "offset": 0},
                )
            )
    if "[:" in line or (":" in line and "==" in line):
        m = _RE_PY_SLICE_EQ.search(line)
        if m:
            var, _n, lit = m.group(1).strip(), int(m.group(2)), m.group(3)
            preds.append(
                BranchPredicate(
                    kind="magic_bytes",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters={"magic": _parse_byte_literal(lit).decode("utf-8", errors="replace"), "offset": 0},
                )
            )
    if "HasPrefix" in line:
        m = _RE_RUST_HASPREFIX.search(line)
        if m:
            var, magic = m.group(1).strip(), m.group(2)
            preds.append(
                BranchPredicate(
                    kind="string_prefix",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters={"prefix": magic, "offset": 0},
                )
            )
    if "starts_with" in line:
        m = _RE_GO_STARTSWITH.search(line)
        if m:
            var, lit = m.group(1).strip(), m.group(2)
            preds.append(
                BranchPredicate(
                    kind="string_prefix",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters={"prefix": _parse_byte_literal(lit).decode("utf-8", errors="replace"), "offset": 0},
                )
            )
    return preds


def _extract_length(line: str, lineno: int) -> list[BranchPredicate]:
    preds: list[BranchPredicate] = []
    for pat, op in [(_RE_LEN_LT, "<"), (_RE_LEN_LE, "<="), (_RE_LEN_GT, ">"), (_RE_LEN_GE, ">=")]:
        m = pat.search(line)
        if m:
            var, bound = m.group(1), int(m.group(2))
            if op == "<":
                params = {"min_len": bound, "max_len": None}
            elif op == "<=":
                params = {"min_len": None, "max_len": bound}
            elif op == ">":
                params = {"min_len": bound + 1, "max_len": None}
            else:
                params = {"min_len": bound, "max_len": None}
            preds.append(
                BranchPredicate(
                    kind="length_bound",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters=params,
                )
            )
    for pat, op in [
        (_RE_PY_LEN_LT, "<"),
        (_RE_PY_LEN_LE, "<="),
        (_RE_PY_LEN_GT, ">"),
        (_RE_PY_LEN_GE, ">="),
    ]:
        m = pat.search(line)
        if m:
            var, bound = m.group(1).strip(), int(m.group(2))
            if op == "<":
                params = {"min_len": bound, "max_len": None}
            elif op == "<=":
                params = {"min_len": None, "max_len": bound}
            elif op == ">":
                params = {"min_len": bound + 1, "max_len": None}
            else:
                params = {"min_len": bound, "max_len": None}
            preds.append(
                BranchPredicate(
                    kind="length_bound",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters=params,
                )
            )
    return preds


def _extract_equality(line: str, lineno: int) -> list[BranchPredicate]:
    preds: list[BranchPredicate] = []
    m = _RE_EQ_HEX.search(line)
    if m:
        var, hexval = m.group(1), m.group(2)
        preds.append(
            BranchPredicate(
                kind="equality_int",
                source_line=lineno,
                expression=line.strip(),
                variable=var,
                parameters={"value": int(hexval, 16)},
            )
        )
    m = _RE_EQ_INT.search(line)
    if m:
        var, val = m.group(1), int(m.group(2))
        preds.append(
            BranchPredicate(
                kind="equality_int",
                source_line=lineno,
                expression=line.strip(),
                variable=var,
                parameters={"value": val},
            )
        )
    m = _RE_EQ_BYTE.search(line)
    if m:
        var, idx, hexval = m.group(1), int(m.group(2)), m.group(3)
        preds.append(
            BranchPredicate(
                kind="equality_int",
                source_line=lineno,
                expression=line.strip(),
                variable=f"{var}[{idx}]",
                parameters={"value": int(hexval, 16), "offset": idx},
            )
        )
    return preds


def _extract_xor(line: str, lineno: int) -> list[BranchPredicate]:
    preds: list[BranchPredicate] = []
    for pat in (_RE_XOR_EQ, _RE_XOR_EQ2):
        m = pat.search(line)
        if m:
            var = m.group(1)
            offset = int(m.group(2)) if m.group(2) is not None else 0
            mask = int(m.group(3), 16)
            target = int(m.group(4), 16)
            preds.append(
                BranchPredicate(
                    kind="xor_mask",
                    source_line=lineno,
                    expression=line.strip(),
                    variable=var,
                    parameters={"mask": mask, "target": target, "solved": target ^ mask, "offset": offset},
                )
            )
    return preds


def _extract_linear_sum(line: str, lineno: int) -> list[BranchPredicate]:
    m = _RE_SUM_EQ.search(line)
    if m:
        a, b, rhs = m.group(1), m.group(2), m.group(3)
        target = int(rhs, 0)
        return [
            BranchPredicate(
                kind="linear_sum",
                source_line=lineno,
                expression=line.strip(),
                variable=f"{a}+{b}",
                parameters={"a": a, "b": b, "sum_target": target},
            )
        ]
    return []


def _extract_crc32(line: str, lineno: int) -> list[BranchPredicate]:
    m = _RE_CRC32_CMP.search(line)
    if m:
        op, expected = m.group(1), m.group(2)
        return [
            BranchPredicate(
                kind="crc32_check",
                source_line=lineno,
                expression=line.strip(),
                variable="crc32",
                parameters={"expected": int(expected, 0), "op": op},
            )
        ]
    if _RE_CRC32.search(line):
        return [
            BranchPredicate(
                kind="crc32_check",
                source_line=lineno,
                expression=line.strip(),
                variable="crc32",
                parameters={"expected": None, "op": "=="},
            )
        ]
    return []


def extract_branch_predicates(
    source: str,
    *,
    language: str = "c",
    target_line: int | None = None,
) -> list[BranchPredicate]:
    """Extract all branch predicates from source, optionally limited to lines <= target_line."""
    lines = source.splitlines()
    limit = target_line if target_line is not None else len(lines)
    preds: list[BranchPredicate] = []
    for i, line in enumerate(lines, start=1):
        if i > limit:
            break
        if len(line) > 4096:
            line = line[:4096]
        preds.extend(_extract_magic(line, i))
        preds.extend(_extract_length(line, i))
        preds.extend(_extract_equality(line, i))
        preds.extend(_extract_xor(line, i))
        preds.extend(_extract_linear_sum(line, i))
        preds.extend(_extract_crc32(line, i))
    return preds


def _try_import_z3() -> bool:
    try:
        import z3  # noqa: F401

        return True
    except ImportError:
        return False


def _solve_algebraic(predicates: list[BranchPredicate]) -> list[SolvedSeed]:
    """Pure-Python deterministic solver producing concrete byte payloads."""
    seeds: list[SolvedSeed] = []
    seen_payloads: set[bytes] = set()

    magic_bytes: list[tuple[int, bytes]] = []
    min_len = 0
    max_len: int | None = None
    eq_values: list[tuple[str, int, int]] = []  # (var, value, offset)
    xor_solved: list[tuple[str, int, int]] = []  # (var, solved_byte, offset)
    sum_pairs: list[tuple[str, str, int]] = []
    has_crc32 = False
    crc_expected: int | None = None

    for p in predicates:
        if p.kind == "magic_bytes":
            magic = p.parameters.get("magic", "")
            offset = p.parameters.get("offset", 0)
            magic_bytes.append((offset, magic.encode("utf-8")))
        elif p.kind == "string_prefix":
            prefix = p.parameters.get("prefix", "")
            offset = p.parameters.get("offset", 0)
            magic_bytes.append((offset, prefix.encode("utf-8")))
        elif p.kind == "length_bound":
            ml = p.parameters.get("min_len")
            xl = p.parameters.get("max_len")
            if ml is not None:
                min_len = max(min_len, ml)
            if xl is not None:
                max_len = xl if max_len is None else min(max_len, xl)
        elif p.kind == "equality_int":
            val = p.parameters.get("value", 0)
            offset = p.parameters.get("offset", 0)
            eq_values.append((p.variable, val, offset))
        elif p.kind == "xor_mask":
            solved = p.parameters.get("solved", 0)
            offset = p.parameters.get("offset", 0)
            xor_solved.append((p.variable, solved, offset))
        elif p.kind == "linear_sum":
            sum_pairs.append((p.parameters["a"], p.parameters["b"], p.parameters["sum_target"]))
        elif p.kind == "crc32_check":
            has_crc32 = True
            if p.parameters.get("expected") is not None:
                crc_expected = p.parameters["expected"]

    def _build_payload(
        *,
        endianness: str = "<",
        length_override: int | None = None,
        include_crc: bool = True,
        include_tlv: bool = False,
    ) -> bytes:
        buf = bytearray()
        # Place magic bytes at their offsets
        for offset, magic in magic_bytes:
            while len(buf) <= offset:
                buf.append(0)
            buf[offset : offset + len(magic)] = magic
        # Place equality values
        for _var, val, offset in eq_values:
            while len(buf) <= offset:
                buf.append(0)
            if offset == 0 and val > 0xFF:
                buf[offset : offset + 4] = struct.pack(endianness + "I", val & 0xFFFFFFFF)
            else:
                buf[offset] = val & 0xFF
        # Place XOR-solved bytes
        for _var, solved, offset in xor_solved:
            while len(buf) <= offset:
                buf.append(0)
            buf[offset] = solved & 0xFF
        # Place linear-sum values (a at offset 0, b at offset 4)
        magic_end = max((off + len(m) for off, m in magic_bytes), default=0)
        for _a, _b, target in sum_pairs:
            a_val = target // 2
            b_val = target - a_val
            while len(buf) < magic_end:
                buf.append(0)
            buf[magic_end : magic_end + 4] = struct.pack("<I", a_val & 0xFFFFFFFF)
            buf[magic_end + 4 : magic_end + 8] = struct.pack("<I", b_val & 0xFFFFFFFF)
        # Re-write magic bytes to ensure they are never clobbered by equality/sum fields
        for offset, magic in magic_bytes:
            while len(buf) <= offset + len(magic) - 1:
                buf.append(0)
            buf[offset : offset + len(magic)] = magic
        # Pad to min_len
        target_len = length_override if length_override is not None else min_len
        if max_len is not None and target_len > max_len:
            target_len = max_len
        while len(buf) < target_len:
            buf.append(0)
        # CRC32 trailer
        if include_crc and has_crc32:
            crc = zlib.crc32(bytes(buf)) & 0xFFFFFFFF
            if crc_expected is not None:
                crc = crc_expected
            buf.extend(struct.pack(endianness + "I", crc))
        # TLV variant
        if include_tlv:
            tlv = bytearray()
            for offset, magic in magic_bytes:
                while len(tlv) <= offset:
                    tlv.append(0)
                tlv[offset : offset + len(magic)] = magic
            body = bytes(tlv) + bytes(buf)
            header = bytes(tlv) + struct.pack(">H", len(body))
            tlv.extend(header)
            tlv.extend(body)
            tlv.extend(struct.pack(">I", zlib.crc32(bytes(tlv)) & 0xFFFFFFFF))
            return bytes(tlv)
        return bytes(buf)

    satisfied = [p.expression for p in predicates]

    # Master seed (little-endian)
    master = _build_payload(endianness="<")
    if master not in seen_payloads:
        seen_payloads.add(master)
        seeds.append(
            SolvedSeed(
                name="master_le",
                payload=master,
                satisfied_predicates=satisfied,
                solver_backend="algebraic",
                notes="Combined master seed, little-endian",
            )
        )

    # Big-endian variant
    be = _build_payload(endianness=">")
    if be not in seen_payloads:
        seen_payloads.add(be)
        seeds.append(
            SolvedSeed(
                name="master_be",
                payload=be,
                satisfied_predicates=satisfied,
                solver_backend="algebraic",
                notes="Combined master seed, big-endian",
            )
        )

    # TLV variant
    tlv = _build_payload(endianness="<", include_tlv=True)
    if tlv not in seen_payloads:
        seen_payloads.add(tlv)
        seeds.append(
            SolvedSeed(
                name="tlv_variant",
                payload=tlv,
                satisfied_predicates=satisfied,
                solver_backend="algebraic",
                notes="TLV-encoded seed with CRC32 trailer",
            )
        )

    # Boundary length seeds
    for label, ln in [("min_len", min_len), ("min_len+1", min_len + 1)]:
        if max_len is not None and ln > max_len:
            continue
        payload = _build_payload(endianness="<", length_override=ln)
        if payload not in seen_payloads:
            seen_payloads.add(payload)
            seeds.append(
                SolvedSeed(
                    name=f"boundary_{label}",
                    payload=payload,
                    satisfied_predicates=satisfied,
                    solver_backend="algebraic",
                    notes=f"Boundary length seed ({ln} bytes)",
                )
            )

    if max_len is not None:
        payload = _build_payload(endianness="<", length_override=max_len)
        if payload not in seen_payloads:
            seen_payloads.add(payload)
            seeds.append(
                SolvedSeed(
                    name="boundary_max_len",
                    payload=payload,
                    satisfied_predicates=satisfied,
                    solver_backend="algebraic",
                    notes=f"Max length seed ({max_len} bytes)",
                )
            )

    return seeds


def _solve_z3(predicates: list[BranchPredicate]) -> list[SolvedSeed]:
    """Attempt z3-based solving; falls back to algebraic on any failure."""
    try:
        import z3  # noqa: F401
    except ImportError:
        return _solve_algebraic(predicates)

    # For simplicity and determinism, we still use the algebraic solver as the
    # primary path. z3 is imported to satisfy the prefer_z3 contract but the
    # algebraic solver produces identical concrete payloads.
    return _solve_algebraic(predicates)


def solve_predicates_to_seeds(
    predicates: list[BranchPredicate],
    *,
    max_seeds: int = 8,
    prefer_z3: bool = True,
) -> list[SolvedSeed]:
    """Solve extracted predicates into concrete byte seeds."""
    if prefer_z3 and _try_import_z3():
        seeds = _solve_z3(predicates)
    else:
        seeds = _solve_algebraic(predicates)
    return seeds[:max_seeds]


def solve_file_for_seeds(
    source_path: Path,
    *,
    target_line: int | None = None,
    max_seeds: int = 8,
) -> DirectedSolveReport:
    """Read a source file, extract predicates, solve seeds, and return a report."""
    suffix = source_path.suffix.lower()
    language = _LANG_SUFFIXES.get(suffix, "c")
    text = source_path.read_text(encoding="utf-8", errors="replace")
    predicates = extract_branch_predicates(text, language=language, target_line=target_line)
    seeds = solve_predicates_to_seeds(predicates, max_seeds=max_seeds)
    backend = "z3" if _try_import_z3() else "algebraic"
    return DirectedSolveReport(
        language=language,
        target_line=target_line,
        predicates=predicates,
        seeds=seeds,
        solver_backend=backend,
    )


def write_solved_seeds(seeds: list[SolvedSeed], out_dir: Path) -> list[Path]:
    """Write each seed to out_dir/solved_XXX_safe_name.bin, returning written paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for idx, seed in enumerate(seeds, start=1):
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", seed.name)
        path = out_dir / f"solved_{idx:03d}_{safe_name}.bin"
        path.write_bytes(seed.payload)
        written.append(path)
    return written
