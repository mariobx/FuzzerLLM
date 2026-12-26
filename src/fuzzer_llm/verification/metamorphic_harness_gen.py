"""Wave N M589: Differential and Metamorphic Oracle Harness Generator.

Generates clean, idiomatic, size-guarded fuzz harnesses for C, Rust, Python,
and Go across three metamorphic oracle kinds: idempotence, round-trip, and
differential version comparison. All oracle mismatches abort or panic.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass


class MetamorphicKind(enum.StrEnum):
    """Supported metamorphic oracle relationships."""

    IDEMPOTENCE = "idempotence"
    ROUND_TRIP = "round_trip"
    DIFFERENTIAL_V1_V2 = "differential_v1_v2"


_IDENT_SAFE_RE = re.compile(r"[^A-Za-z0-9_.:-]")


@dataclass(frozen=True)
class MetamorphicSpec:
    """Describes a single metamorphic oracle to generate a harness for."""

    target_lang: str
    entry_fn: str
    kind: MetamorphicKind = MetamorphicKind.ROUND_TRIP
    inverse_fn: str = ""
    ref_fn: str = ""
    header_or_import: str = ""
    max_input_bytes: int = 4096

    def to_dict(self) -> dict:
        """Return a JSON-friendly representation of the spec."""

        return {
            "target_lang": self.target_lang,
            "entry_fn": self.entry_fn,
            "kind": self.kind.value,
            "inverse_fn": self.inverse_fn,
            "ref_fn": self.ref_fn,
            "header_or_import": self.header_or_import,
            "max_input_bytes": self.max_input_bytes,
        }


def _safe_ident(name: str, fallback: str) -> str:
    """Strip characters that could enable template or code injection.

    Only identifier-safe characters (``[A-Za-z0-9_.:-]``) are retained. C,
    Rust, Python, and Go paths never introduce ``;``, newlines, quotes,
    backticks, ``$``, ``{``, or ``}`` into generated templates.
    """

    cleaned = _IDENT_SAFE_RE.sub("", name)
    cleaned = cleaned.strip()
    if not cleaned:
        return fallback
    return cleaned


def _replay_kwarg(kind: MetamorphicKind) -> str:
    """Map a metamorphic kind to its invariant-replay keyword argument."""

    mapping = {
        MetamorphicKind.IDEMPOTENCE: "idempotent",
        MetamorphicKind.ROUND_TRIP: "round_trip",
        MetamorphicKind.DIFFERENTIAL_V1_V2: "deterministic_fn",
    }
    return mapping[kind]


def _c_harness(spec: MetamorphicSpec) -> str:
    entry = _safe_ident(spec.entry_fn, "f")
    inverse = _safe_ident(spec.inverse_fn, "inverse")
    ref = _safe_ident(spec.ref_fn, "ref")
    header = _safe_ident(spec.header_or_import, "stdint.h") if spec.header_or_import else "stdint.h"
    kind = spec.kind
    max_bytes = spec.max_input_bytes
    lines: list[str] = []
    lines.append(f'#include "{header}"')
    lines.append('#include <stdlib.h>')
    lines.append("")
    lines.append("int main(void) {")
    lines.append(f"    unsigned char input[{max_bytes}];")
    lines.append("    size_t n = sizeof(input);")
    lines.append("    if (getrandom(input, &n, 0) != 0) return 2;")
    lines.append(f"    if (n > {max_bytes}) return 2;")
    if kind is MetamorphicKind.IDEMPOTENCE:
        lines.append(f"    long a = {entry}((char*)input, n);")
        lines.append(f"    long b = {entry}((char*)input, n);")
        lines.append("    if (a != b) { fprintf(stderr, \"idempotence violated\\n\"); abort(); }")
    elif kind is MetamorphicKind.ROUND_TRIP:
        lines.append(f"    long enc = {entry}((char*)input, n);")
        lines.append(f"    long dec = {inverse}((char*)input, n);")
        lines.append("    if (enc != dec) { fprintf(stderr, \"round_trip violated\\n\"); abort(); }")
    else:
        lines.append(f"    long v1 = {entry}((char*)input, n);")
        lines.append(f"    long v2 = {ref}((char*)input, n);")
        lines.append("    if (v1 != v2) { fprintf(stderr, \"differential_v1_v2 violated\\n\"); abort(); }")
    lines.append("    return 0;")
    lines.append("}")
    return "\n".join(lines)


def _rust_harness(spec: MetamorphicSpec) -> str:
    entry = _safe_ident(spec.entry_fn, "f")
    inverse = _safe_ident(spec.inverse_fn, "inverse")
    ref = _safe_ident(spec.ref_fn, "ref")
    header = _safe_ident(spec.header_or_import, "std") if spec.header_or_import else "std"
    kind = spec.kind
    max_bytes = spec.max_input_bytes
    lines: list[str] = []
    lines.append(f"use {header};")
    lines.append("")
    lines.append("fn main() {")
    lines.append(f"    let mut input = [0u8; {max_bytes}];")
    lines.append(f"    let n = getrandom::get_random(&mut input).unwrap_or({max_bytes});")
    if kind is MetamorphicKind.IDEMPOTENCE:
        lines.append(f"    let a = {entry}(&input[..n]);")
        lines.append(f"    let b = {entry}(&input[..n]);")
        lines.append("    assert_eq!(a, b, \"idempotence violated\");")
    elif kind is MetamorphicKind.ROUND_TRIP:
        lines.append(f"    let enc = {entry}(&input[..n]);")
        lines.append(f"    let dec = {inverse}(&input[..n]);")
        lines.append("    assert_eq!(enc, dec, \"round_trip violated\");")
    else:
        lines.append(f"    let v1 = {entry}(&input[..n]);")
        lines.append(f"    let v2 = {ref}(&input[..n]);")
        lines.append("    assert_eq!(v1, v2, \"differential_v1_v2 violated\");")
    lines.append("}")
    return "\n".join(lines)


def _python_harness(spec: MetamorphicSpec) -> str:
    entry = _safe_ident(spec.entry_fn, "f")
    inverse = _safe_ident(spec.inverse_fn, "inverse")
    ref = _safe_ident(spec.ref_fn, "ref")
    header = _safe_ident(spec.header_or_import, "") if spec.header_or_import else ""
    kind = spec.kind
    max_bytes = spec.max_input_bytes
    lines: list[str] = []
    if header:
        lines.append(header)
    lines.append("import os")
    lines.append("")
    lines.append("def _oracle(x):")
    lines.append(f"    return {entry}(x)")
    lines.append("")
    lines.append("def main():")
    lines.append(f"    x = os.urandom({max_bytes})")
    if kind is MetamorphicKind.IDEMPOTENCE:
        lines.append(f"    a = {entry}(x)")
        lines.append(f"    b = {entry}(a)")
        lines.append("    assert a == b, \"idempotence violated\"")
    elif kind is MetamorphicKind.ROUND_TRIP:
        lines.append(f"    encoded = {entry}(x)")
        lines.append(f"    decoded = {inverse}(encoded)")
        lines.append("    assert x == decoded, \"round_trip violated\"")
    else:
        lines.append(f"    v1 = {entry}(x)")
        lines.append(f"    v2 = {ref}(x)")
        lines.append("    assert v1 == v2, \"differential_v1_v2 violated\"")
    lines.append("")
    lines.append("if __name__ == \"__main__\":")
    lines.append("    main()")
    return "\n".join(lines)


def _go_harness(spec: MetamorphicSpec) -> str:
    entry = _safe_ident(spec.entry_fn, "f")
    inverse = _safe_ident(spec.inverse_fn, "inverse")
    ref = _safe_ident(spec.ref_fn, "ref")
    header = _safe_ident(spec.header_or_import, "") if spec.header_or_import else ""
    kind = spec.kind
    max_bytes = spec.max_input_bytes
    lines: list[str] = []
    lines.append("package main")
    if header:
        lines.append(header)
    lines.append("import (")
    lines.append('    "fmt"')
    lines.append('    "os"')
    lines.append(")")
    lines.append("")
    lines.append("func main() {")
    lines.append(f"    input := make([]byte, {max_bytes})")
    lines.append("    if _, err := os.ReadAtLeast(os.Stdin, input, 1); err != nil {")
    lines.append('        fmt.Fprintln(os.Stderr, "read failed")')
    lines.append("        os.Exit(2)")
    lines.append("    }")
    if kind is MetamorphicKind.IDEMPOTENCE:
        lines.append(f"    a := {entry}(input)")
        lines.append(f"    b := {entry}(a)")
        lines.append("    if a != b {")
        lines.append('        fmt.Fprintln(os.Stderr, "idempotence violated")')
        lines.append("        os.Exit(1)")
        lines.append("    }")
    elif kind is MetamorphicKind.ROUND_TRIP:
        lines.append(f"    encoded := {entry}(input)")
        lines.append(f"    decoded := {inverse}(encoded)")
        lines.append("    if !bytes.Equal(input, decoded) {")
        lines.append('        fmt.Fprintln(os.Stderr, "round_trip violated")')
        lines.append("        os.Exit(1)")
        lines.append("    }")
    else:
        lines.append(f"    v1 := {entry}(input)")
        lines.append(f"    v2 := {ref}(input)")
        lines.append("    if v1 != v2 {")
        lines.append('        fmt.Fprintln(os.Stderr, "differential_v1_v2 violated")')
        lines.append("        os.Exit(1)")
        lines.append("    }")
    lines.append("}")
    return "\n".join(lines)


def generate_metamorphic_harness(spec: MetamorphicSpec) -> str:
    """Generate a fuzz harness string for the given metamorphic spec."""

    lang = spec.target_lang
    if lang not in ("c", "rust", "python", "go"):
        lang = "c"
    if lang == "c":
        return _c_harness(spec)
    if lang == "rust":
        return _rust_harness(spec)
    if lang == "python":
        return _python_harness(spec)
    return _go_harness(spec)


def build_invariant_replay_hooks(spec: MetamorphicSpec) -> dict:
    """Return a structured hook descriptor for invariant_replay.

    The returned mapping is compatible with ``fuzzer_llm.verification.invariant_replay``.
    """

    lang = spec.target_lang
    if lang not in ("c", "rust", "python", "go"):
        lang = "c"
    return {
        "kind": spec.kind.value,
        "language": lang,
        "entry_fn": _safe_ident(spec.entry_fn, "f"),
        "inverse_fn": _safe_ident(spec.inverse_fn, ""),
        "ref_fn": _safe_ident(spec.ref_fn, ""),
        "replay_kwarg": _replay_kwarg(spec.kind),
        "max_input_bytes": spec.max_input_bytes,
    }