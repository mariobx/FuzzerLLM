"""Wave H M545: Structured Differential and Property-Based Oracle Templates.

Pure stdlib, fully static/offline. Zero network calls in rendered scaffolds.

This module emits property-based oracle templates for parsers and codecs.
Each template is generated from a sanitized symbol name so that rendered
code can never suffer identifier injection or syntax breakage.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Literal

CodecOracleKind = Literal["round_trip", "idempotent", "differential"]

# Strict safe-identifier pattern: must start with a letter/underscore and
# contain only alphanumeric characters or underscores thereafter.
_SAFE_ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _sanitize(symbol: str) -> str:
    """Return a safe identifier for ``symbol`` or a clean default.

    Any character outside the safe identifier set is stripped. If the result
    is empty or starts with a digit, it is prefixed with ``_``. Guarantees a
    valid Python/Rust/C identifier with zero injection surface.
    """
    cleaned = _SAFE_ID_RE.findall(symbol or "")
    joined = "".join(cleaned)
    if not joined:
        return "symbol"
    if not re.match(r"[A-Za-z_]", joined):
        joined = "_" + joined
    return joined


@dataclass(frozen=True)
class OracleTemplateResult:
    """Immutable result of rendering an oracle template."""

    kind: CodecOracleKind
    language: str
    target_symbol: str
    code: str
    invariant: str

    def to_dict(self) -> dict:
        """Serialize the result to a plain dict (JSON-friendly)."""
        return {
            "kind": self.kind,
            "language": self.language,
            "target_symbol": self.target_symbol,
            "code": self.code,
            "invariant": self.invariant,
        }


_RUST_FORBID = "#![forbid(unsafe_code)]\n"


def _render_python(kind, target, secondary) -> tuple[str, str]:
    if kind == "round_trip":
        invariant = "decode(encode(x)) == x"
        code = (
            '"""Round-trip oracle: decode(encode(x)) == x."""\n'
            f"def {target}_encode(x):\n"
            "    return x\n\n"
            f"def {target}_decode(x):\n"
            "    return x\n\n"
            "def check_round_trip(x):\n"
            f"    return {target}_decode({target}_encode(x)) == x\n"
        )
    elif kind == "idempotent":
        invariant = "norm(norm(x)) == norm(x)"
        code = (
            '"""Idempotence oracle: norm(norm(x)) == norm(x)."""\n'
            f"def {target}_norm(x):\n"
            "    return x\n\n"
            "def check_idempotent(x):\n"
            f"    return {target}_norm({target}_norm(x)) == {target}_norm(x)\n"
        )
    else:  # differential
        secondary = secondary or (target + "_other")
        invariant = "primary(bytes) == secondary(bytes) or error-equivalent"
        code = (
            '"""Differential oracle: primary(x) vs secondary(x) on identical bytes."""\n'
            f"def {target}_primary(data):\n"
            "    return bytes(data)\n\n"
            f"def {secondary}_secondary(data):\n"
            "    return bytes(data)\n\n"
            "def check_differential(data):\n"
            f"    return {target}_primary(data) == {secondary}_secondary(data)\n"
        )
    return code, invariant


def _render_rust(kind, target, secondary) -> tuple[str, str]:
    if kind == "round_trip":
        invariant = "decode(encode(x)) == x"
        code = (
            _RUST_FORBID
            + '/// Round-trip oracle: decode(encode(x)) == x.\n'
            + f"pub fn {target}_encode(data: &[u8]) -> Vec<u8> {{\n"
            + "    data.to_vec()\n"
            + "}\n\n"
            + f"pub fn {target}_decode(data: &[u8]) -> Vec<u8> {{\n"
            + "    data.to_vec()\n"
            + "}\n\n"
            + "pub fn check_round_trip(data: &[u8]) -> bool {\n"
            + f"    {target}_decode(&{target}_encode(data)) == data\n"
            + "}\n"
        )
    elif kind == "idempotent":
        invariant = "norm(norm(x)) == norm(x)"
        code = (
            _RUST_FORBID
            + '/// Idempotence oracle: norm(norm(x)) == norm(x).\n'
            + f"pub fn {target}_norm(data: &[u8]) -> Vec<u8> {{\n"
            + "    data.to_vec()\n"
            + "}\n\n"
            + "pub fn check_idempotent(data: &[u8]) -> bool {\n"
            + f"    {target}_norm(&{target}_norm(data)) == {target}_norm(data)\n"
            + "}\n"
        )
    else:  # differential
        secondary = secondary or (target + "_other")
        invariant = "primary(bytes) == secondary(bytes) or error-equivalent"
        code = (
            _RUST_FORBID
            + '/// Differential oracle: primary(x) vs secondary(x) on identical bytes.\n'
            + f"pub fn {target}_primary(data: &[u8]) -> Vec<u8> {{\n"
            + "    data.to_vec()\n"
            + "}\n\n"
            + f"pub fn {secondary}_secondary(data: &[u8]) -> Vec<u8> {{\n"
            + "    data.to_vec()\n"
            + "}\n\n"
            + "pub fn check_differential(data: &[u8]) -> bool {\n"
            + f"    {target}_primary(data) == {secondary}_secondary(data)\n"
            + "}\n"
        )
    return code, invariant


def _render_c(kind, target, secondary) -> tuple[str, str]:
    if kind == "round_trip":
        invariant = "decode(encode(x)) == x"
        code = (
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <string.h>\n\n"
            "/* Round-trip oracle: decode(encode(x)) == x. */\n"
            f"size_t {target}_encode(const uint8_t *x, size_t n, uint8_t *out) {{\n"
            "    if (out == NULL) return 0;\n"
            "    memcpy(out, x, n);\n"
            "    return n;\n"
            "}\n\n"
            f"size_t {target}_decode(const uint8_t *x, size_t n, uint8_t *out) {{\n"
            "    if (out == NULL) return 0;\n"
            "    memcpy(out, x, n);\n"
            "    return n;\n"
            "}\n\n"
            f"int check_round_trip(const uint8_t *x, size_t n) {{\n"
            "    uint8_t buf[256];\n"
            "    size_t m = 0;\n"
            f"    if (n > 255) return 0;\n"
            f"    m = {target}_encode(x, n, buf);\n"
            f"    m = {target}_decode(buf, m, buf);\n"
            "    return m == n && memcmp(buf, x, n) == 0;\n"
            "}\n"
        )
    elif kind == "idempotent":
        invariant = "norm(norm(x)) == norm(x)"
        code = (
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <string.h>\n\n"
            "/* Idempotence oracle: norm(norm(x)) == norm(x). */\n"
            f"size_t {target}_norm(const uint8_t *x, size_t n, uint8_t *out) {{\n"
            "    if (out == NULL) return 0;\n"
            "    memcpy(out, x, n);\n"
            "    return n;\n"
            "}\n\n"
            f"int check_idempotent(const uint8_t *x, size_t n) {{\n"
            "    uint8_t a[256];\n"
            "    uint8_t b[256];\n"
            "    size_t m = 0;\n"
            f"    if (n > 255) return 0;\n"
            f"    m = {target}_norm(x, n, a);\n"
            f"    m = {target}_norm(a, m, b);\n"
            "    return memcmp(a, b, n) == 0;\n"
            "}\n"
        )
    else:  # differential
        secondary = secondary or (target + "_other")
        invariant = "primary(bytes) == secondary(bytes) or error-equivalent"
        code = (
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <string.h>\n\n"
            "/* Differential oracle: primary(x) vs secondary(x) on identical bytes. */\n"
            f"size_t {target}_primary(const uint8_t *x, size_t n, uint8_t *out) {{\n"
            "    if (out == NULL) return 0;\n"
            "    memcpy(out, x, n);\n"
            "    return n;\n"
            "}\n\n"
            f"size_t {secondary}_secondary(const uint8_t *x, size_t n, uint8_t *out) {{\n"
            "    if (out == NULL) return 0;\n"
            "    memcpy(out, x, n);\n"
            "    return n;\n"
            "}\n\n"
            f"int check_differential(const uint8_t *x, size_t n) {{\n"
            "    uint8_t p[256];\n"
            "    uint8_t s[256];\n"
            f"    if (n > 255) return 0;\n"
            f"    {target}_primary(x, n, p);\n"
            f"    {secondary}_secondary(x, n, s);\n"
            "    return memcmp(p, s, n) == 0;\n"
            "}\n"
        )
    return code, invariant


def render_oracle_template(
    kind: CodecOracleKind,
    target_symbol: str,
    language: str = "python",
    *,
    secondary_symbol: str = "",
) -> OracleTemplateResult:
    """Render a property-based oracle template for a parser or codec.

    Parameters
    ----------
    kind:
        One of ``"round_trip"``, ``"idempotent"``, or ``"differential"``.
    target_symbol:
        The primary codec/parser symbol name (sanitized strictly).
    language:
        Target language for the scaffold: ``"python"``, ``"rust"``, or ``"c"``.
    secondary_symbol:
        Optional secondary implementation symbol for differential oracles.

    Returns
    -------
    OracleTemplateResult
        Immutable result whose ``code`` always parses cleanly (Python) or
        compiles under the stated safe-harness constraints (Rust/C).

    Raises
    ------
    ValueError
        If ``kind`` or ``language`` is unsupported.
    """
    target = _sanitize(target_symbol)
    secondary = _sanitize(secondary_symbol) if secondary_symbol else ""

    if language == "python":
        code, invariant = _render_python(kind, target, secondary)
    elif language == "rust":
        code, invariant = _render_rust(kind, target, secondary)
    elif language == "c":
        code, invariant = _render_c(kind, target, secondary)
    else:
        raise ValueError(
            f"unsupported language: {language!r} "
            "(expected 'python', 'rust', or 'c')"
        )

    if kind not in ("round_trip", "idempotent", "differential"):
        raise ValueError(
            f"unsupported oracle kind: {kind!r} "
            "(expected 'round_trip', 'idempotent', or 'differential')"
        )

    result = OracleTemplateResult(
        kind=kind,
        language=language,
        target_symbol=target,
        code=code,
        invariant=invariant,
    )

    if language == "python":
        try:
            ast.parse(result.code)
        except SyntaxError as exc:  # pragma: no cover - defensive invariant
            raise RuntimeError(
                f"rendered Python code failed ast.parse: {exc}"
            ) from exc

    return result