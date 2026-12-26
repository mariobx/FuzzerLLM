"""Metamorphic & roundtrip oracle harness bank.

This module provides a pure-stdlib, offline toolkit for synthesizing
metamorphic testing harnesses across multiple programming languages.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

OracleKind = Literal["roundtrip", "round_trip", "idempotence", "differential", "commutativity", "monotonicity"]
OracleLanguage = Literal["python", "c", "rust", "go"]


@dataclass(frozen=True)
class MetamorphicOracleSpec:
    """Specification for a metamorphic oracle test."""

    oracle_kind: OracleKind
    language: OracleLanguage
    target_name: str
    primary_func: str
    secondary_func: str = ""
    module_or_header: str = "target"
    strict_equality: bool = True


@dataclass
class GeneratedOracleHarness:
    """A generated oracle harness with its source code and metadata."""

    oracle_kind: OracleKind
    language: OracleLanguage
    filename: str
    code: str
    invariant_description: str
    build_or_run_hint: str
    _dataclass_fields: dict[str, Any] = field(default_factory=dict, init=False, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of the harness."""
        return {
            "oracle_kind": self.oracle_kind,
            "language": self.language,
            "filename": self.filename,
            "code": self.code,
            "invariant_description": self.invariant_description,
            "build_or_run_hint": self.build_or_run_hint,
        }

    def to_markdown(self) -> str:
        """Return a Markdown representation of the harness."""
        return (
            f"# Oracle Harness: {self.filename}\n\n"
            f"- **Kind:** {self.oracle_kind}\n"
            f"- **Language:** {self.language}\n"
            f"- **Invariant:** {self.invariant_description}\n"
            f"- **Build/Run:** {self.build_or_run_hint}\n\n"
            f"```{self.language}\n"
            f"{self.code}\n"
            f"```\n"
        )


def _sanitize_identifier(name: str) -> str:
    """Sanitize an identifier for use in generated code."""
    cleaned = re.sub(r"\W", "_", name)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned


def _sanitize_filename(name: str) -> str:
    """Sanitize a filename, preventing path traversal."""
    cleaned = name.replace("..", "_").replace("/", "_").replace(" ", "_")
    return cleaned or "oracle"


def list_supported_oracles() -> list[dict[str, str]]:
    """List all supported oracle kinds with descriptions."""
    return [
        {
            "kind": "roundtrip",
            "title": "Roundtrip Oracle",
            "mathematical_property": "f(g(x)) == x",
            "best_for": "encode/decode, serialize/deserialize pairs",
        },
        {
            "kind": "idempotence",
            "title": "Idempotence Oracle",
            "mathematical_property": "f(f(x)) == f(x)",
            "best_for": "normalize, canonicalize, sanitize, sort",
        },
        {
            "kind": "differential",
            "title": "Differential Oracle",
            "mathematical_property": "f_old(x) == f_new(x)",
            "best_for": "comparing old/new or fast/reference implementations",
        },
        {
            "kind": "commutativity",
            "title": "Commutativity Oracle",
            "mathematical_property": "f(g(x)) == g(f(x))",
            "best_for": "merge, union, intersect, add operations",
        },
        {
            "kind": "monotonicity",
            "title": "Monotonicity Oracle",
            "mathematical_property": "x <= y => f(x) <= f(y)",
            "best_for": "ordering, ranking, sorting operations",
        },
    ]


def _matches_pattern(name: str, patterns: list[str]) -> bool:
    """Check if a function name matches any of the given glob-like patterns."""
    for pattern in patterns:
        if pattern.endswith("*"):
            if name.startswith(pattern[:-1]):
                return True
        elif pattern.startswith("*"):
            if name.endswith(pattern[1:]):
                return True
        elif name == pattern:
            return True
    return False


def _pair_suffix(name: str, suffixes: list[str]) -> str | None:
    """Return the matching suffix if name ends with one of the suffixes."""
    for suffix in suffixes:
        if name.endswith(suffix):
            return suffix
    return None


def recommend_oracles_for_functions(
    function_names: list[str],
) -> list[dict[str, Any]]:
    """Recommend high-ROI metamorphic oracles from a list of function names."""
    recs: list[dict[str, Any]] = []
    lower_map = {fn.lower(): fn for fn in function_names}

    # 1. Roundtrip pairs: encode/decode, serialize/deserialize, compress/decompress, pack/unpack, to_/from_
    pair_prefixes = [
        ("encode", "decode"),
        ("serialize", "deserialize"),
        ("compress", "decompress"),
        ("pack", "unpack"),
        ("to_", "from_"),
    ]
    for fn in function_names:
        low = fn.lower()
        for p1, p2 in pair_prefixes:
            if low.startswith(p1):
                candidate = p2 + low[len(p1):]
                if candidate in lower_map:
                    recs.append(
                        {
                            "oracle_kind": "roundtrip",
                            "kind": "roundtrip",
                            "primary_func": fn,
                            "secondary_func": lower_map[candidate],
                            "functions": [fn, lower_map[candidate]],
                            "reason": f"Inverse pair ({fn}, {lower_map[candidate]})",
                        }
                    )

    # 2. Idempotence: normalize, canonicalize, sanitize, format, clean, sort, dedup
    idemp_prefixes = ("normalize", "canonicalize", "sanitize", "format", "clean", "sort", "dedup")
    for fn in function_names:
        if fn.lower().startswith(idemp_prefixes):
            recs.append(
                {
                    "oracle_kind": "idempotence",
                    "kind": "idempotence",
                    "primary_func": fn,
                    "secondary_func": "",
                    "functions": [fn],
                    "reason": f"Idempotent transform ({fn})",
                }
            )

    # 3. Differential pairs: _fast/_ref, _v1/_v2, _new/_old
    diff_suffixes = [("_fast", "_ref"), ("_v1", "_v2"), ("_new", "_old")]
    for fn in function_names:
        low = fn.lower()
        for s1, s2 in diff_suffixes:
            if low.endswith(s1):
                candidate = low[: -len(s1)] + s2
                if candidate in lower_map:
                    recs.append(
                        {
                            "oracle_kind": "differential",
                            "kind": "differential",
                            "primary_func": fn,
                            "secondary_func": lower_map[candidate],
                            "functions": [fn, lower_map[candidate]],
                            "reason": f"Implementation pair ({fn}, {lower_map[candidate]})",
                        }
                    )

    # 4. Commutativity: merge, union, intersect, add
    comm_prefixes = ("merge", "union", "intersect", "add")
    for fn in function_names:
        if fn.lower().startswith(comm_prefixes):
            recs.append(
                {
                    "oracle_kind": "commutativity",
                    "kind": "commutativity",
                    "primary_func": fn,
                    "secondary_func": "",
                    "functions": [fn],
                    "reason": f"Commutative binary op ({fn})",
                }
            )

    return recs


def _generate_python_harness(spec: MetamorphicOracleSpec) -> str:
    """Generate a Python oracle harness."""
    primary = _sanitize_identifier(spec.primary_func)
    secondary = _sanitize_identifier(spec.secondary_func)
    target = _sanitize_identifier(spec.target_name)

    if spec.oracle_kind == "roundtrip":
        return (
            f"import {target}\n\n"
            f"def test_roundtrip():\n"
            f"    import random\n"
            f"    for _ in range(100):\n"
            f"        x = random.randint(0, 1000)\n"
            f"        assert {target}.{primary}({target}.{secondary}(x)) == x\n"
        )
    elif spec.oracle_kind == "idempotence":
        return (
            f"import {target}\n\n"
            f"def test_idempotence():\n"
            f"    import random\n"
            f"    for _ in range(100):\n"
            f"        x = random.randint(0, 1000)\n"
            f"        first = {target}.{primary}(x)\n"
            f"        second = {target}.{primary}(first)\n"
            f"        assert first == second\n"
        )
    elif spec.oracle_kind == "differential":
        return (
            f"import {target}\n\n"
            f"def test_differential():\n"
            f"    import random\n"
            f"    for _ in range(100):\n"
            f"        x = random.randint(0, 1000)\n"
            f"        assert {target}.{primary}(x) == {target}.{secondary}(x)\n"
        )
    elif spec.oracle_kind == "commutativity":
        return (
            f"import {target}\n\n"
            f"def test_commutativity():\n"
            f"    import random\n"
            f"    for _ in range(100):\n"
            f"        x = random.randint(0, 1000)\n"
            f"        y = random.randint(0, 1000)\n"
            f"        assert {target}.{primary}({target}.{secondary}(x), y) == {target}.{secondary}({target}.{primary}(x), y)\n"
        )
    else:  # monotonicity
        return (
            f"import {target}\n\n"
            f"def test_monotonicity():\n"
            f"    import random\n"
            f"    for _ in range(100):\n"
            f"        x = random.randint(0, 500)\n"
            f"        y = random.randint(x, 1000)\n"
            f"        assert {target}.{primary}(x) <= {target}.{primary}(y)\n"
        )


def _generate_c_harness(spec: MetamorphicOracleSpec) -> str:
    """Generate a C oracle harness."""
    primary = _sanitize_identifier(spec.primary_func)
    secondary = _sanitize_identifier(spec.secondary_func)
    header = spec.module_or_header

    includes = ""
    if header.endswith((".h", ".hpp")):
        includes = f'#include "{header}"\n'

    prototypes = f"extern int {primary}(int);\n"
    if spec.secondary_func:
        prototypes += f"extern int {secondary}(int);\n"

    if spec.oracle_kind == "roundtrip":
        body = (
            "    for (int i = 0; i < 100; i++) {\n"
            "        int x = rand() % 1000;\n"
            f"        if ({primary}({secondary}(x)) != x) return 1;\n"
            "    }\n"
        )
    elif spec.oracle_kind == "idempotence":
        body = (
            "    for (int i = 0; i < 100; i++) {\n"
            "        int x = rand() % 1000;\n"
            f"        int first = {primary}(x);\n"
            f"        int second = {primary}(first);\n"
            "        if (first != second) return 1;\n"
            "    }\n"
        )
    elif spec.oracle_kind == "differential":
        body = (
            "    for (int i = 0; i < 100; i++) {\n"
            "        int x = rand() % 1000;\n"
            f"        if ({primary}(x) != {secondary}(x)) return 1;\n"
            "    }\n"
        )
    elif spec.oracle_kind == "commutativity":
        body = (
            "    for (int i = 0; i < 100; i++) {\n"
            "        int x = rand() % 500;\n"
            "        int y = rand() % 500 + x;\n"
            f"        if ({primary}({secondary}(x), y) != {secondary}({primary}(x), y)) return 1;\n"
            "    }\n"
        )
    else:  # monotonicity
        body = (
            "    for (int i = 0; i < 100; i++) {\n"
            "        int x = rand() % 500;\n"
            "        int y = rand() % 500 + x;\n"
            f"        if ({primary}(x) > {primary}(y)) return 1;\n"
            "    }\n"
        )

    return (
        f"{includes}"
        f"#include <stdio.h>\n"
        f"#include <stdlib.h>\n\n"
        f"{prototypes}\n\n"
        f"int main(void) {{\n"
        f"{body}"
        f"    return 0;\n"
        f"}}\n"
    )


def _generate_rust_harness(spec: MetamorphicOracleSpec) -> str:
    """Generate a Rust oracle harness."""
    primary = _sanitize_identifier(spec.primary_func)
    secondary = _sanitize_identifier(spec.secondary_func)

    if spec.oracle_kind == "roundtrip":
        return (
            f"fn test_roundtrip() {{\n"
            f"    for _ in 0..100 {{\n"
            f"        let x: i32 = rand();\n"
            f"        assert_eq!({primary}({secondary}(x)), x);\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "idempotence":
        return (
            f"fn test_idempotence() {{\n"
            f"    for _ in 0..100 {{\n"
            f"        let x: i32 = rand();\n"
            f"        let first = {primary}(x);\n"
            f"        let second = {primary}(first);\n"
            f"        assert_eq!(first, second);\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "differential":
        return (
            f"fn test_differential() {{\n"
            f"    for _ in 0..100 {{\n"
            f"        let x: i32 = rand();\n"
            f"        assert_eq!({primary}(x), {secondary}(x));\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "commutativity":
        return (
            f"fn test_commutativity() {{\n"
            f"    for _ in 0..100 {{\n"
            f"        let x: i32 = rand();\n"
            f"        let y: i32 = rand();\n"
            f"        assert_eq!({primary}({secondary}(x), y), {secondary}({primary}(x), y));\n"
            f"    }}\n"
            f"}}\n"
        )
    else:  # monotonicity
        return (
            f"fn test_monotonicity() {{\n"
            f"    for _ in 0..100 {{\n"
            f"        let x: i32 = rand();\n"
            f"        let y: i32 = x + rand();\n"
            f"        assert!({primary}(x) <= {primary}(y));\n"
            f"    }}\n"
            f"}}\n"
        )


def _generate_go_harness(spec: MetamorphicOracleSpec) -> str:
    """Generate a Go oracle harness."""
    primary = _sanitize_identifier(spec.primary_func)
    secondary = _sanitize_identifier(spec.secondary_func)

    if spec.oracle_kind == "roundtrip":
        return (
            f"func TestRoundtrip(t *testing.T) {{\n"
            f"    for i := 0; i < 100; i++ {{\n"
            f"        x := rand.Intn(1000)\n"
            f"        if {primary}({secondary}(x)) != x {{\n"
            f"            t.Fatal(\"roundtrip failed\")\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "idempotence":
        return (
            f"func TestIdempotence(t *testing.T) {{\n"
            f"    for i := 0; i < 100; i++ {{\n"
            f"        x := rand.Intn(1000)\n"
            f"        first := {primary}(x)\n"
            f"        second := {primary}(first)\n"
            f"        if first != second {{\n"
            f"            t.Fatal(\"idempotence failed\")\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "differential":
        return (
            f"func TestDifferential(t *testing.T) {{\n"
            f"    for i := 0; i < 100; i++ {{\n"
            f"        x := rand.Intn(1000)\n"
            f"        if {primary}(x) != {secondary}(x) {{\n"
            f"            t.Fatal(\"differential failed\")\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
        )
    elif spec.oracle_kind == "commutativity":
        return (
            f"func TestCommutativity(t *testing.T) {{\n"
            f"    for i := 0; i < 100; i++ {{\n"
            f"        x := rand.Intn(500)\n"
            f"        y := rand.Intn(500) + x\n"
            f"        if {primary}({secondary}(x), y) != {secondary}({primary}(x), y) {{\n"
            f"            t.Fatal(\"commutativity failed\")\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
        )
    else:  # monotonicity
        return (
            f"func TestMonotonicity(t *testing.T) {{\n"
            f"    for i := 0; i < 100; i++ {{\n"
            f"        x := rand.Intn(500)\n"
            f"        y := rand.Intn(500) + x\n"
            f"        if {primary}(x) > {primary}(y) {{\n"
            f"            t.Fatal(\"monotonicity failed\")\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
        )


def synthesize_metamorphic_harness(spec: MetamorphicOracleSpec) -> GeneratedOracleHarness:
    """Synthesize a metamorphic oracle harness for the given spec."""
    language = spec.language
    oracle_kind = normalize_oracle_kind(spec.oracle_kind)

    if language == "python":
        code = _generate_python_harness(spec)
        filename = f"test_{_sanitize_filename(spec.target_name)}_{oracle_kind}.py"
        hint = "Run with: python test_file.py"
    elif language == "c":
        code = _generate_c_harness(spec)
        filename = f"test_{_sanitize_filename(spec.target_name)}_{oracle_kind}.c"
        hint = f"Compile with: clang -std=c11 -Wall -Wextra -fsyntax-only {filename}"
    elif language == "rust":
        code = _generate_rust_harness(spec)
        filename = f"test_{_sanitize_filename(spec.target_name)}_{oracle_kind}.rs"
        hint = "Run with: cargo test"
    elif language == "go":
        code = _generate_go_harness(spec)
        filename = f"test_{_sanitize_filename(spec.target_name)}_{oracle_kind}_test.go"
        hint = "Run with: go test"
    else:
        raise ValueError(f"Unsupported language: {language}")

    if oracle_kind == "roundtrip":
        invariant = f"Roundtrip: {spec.primary_func}({spec.secondary_func}(x)) == x"
    elif oracle_kind == "idempotence":
        invariant = f"Idempotence: {spec.primary_func}({spec.primary_func}(x)) == {spec.primary_func}(x)"
    elif oracle_kind == "differential":
        invariant = f"Differential: {spec.primary_func}(x) == {spec.secondary_func}(x)"
    elif oracle_kind == "commutativity":
        invariant = f"Commutativity: {spec.primary_func}({spec.secondary_func}(x)) == {spec.secondary_func}({spec.primary_func}(x))"
    else:  # monotonicity
        invariant = f"Monotonicity: x <= y => {spec.primary_func}(x) <= {spec.primary_func}(y)"

    return GeneratedOracleHarness(
        oracle_kind=oracle_kind,
        language=language,
        filename=filename,
        code=code,
        invariant_description=invariant,
        build_or_run_hint=hint,
    )


def write_oracle_harness(harness: GeneratedOracleHarness, out_dir: Path) -> Path:
    """Write the harness to out_dir, ensuring it stays within the directory."""
    resolved_out_dir = out_dir.resolve()
    target_path = (resolved_out_dir / harness.filename).resolve()
    if not target_path.is_relative_to(resolved_out_dir):
        raise ValueError(f"Refusing to write outside {resolved_out_dir}")
    with open(target_path, "w", encoding="utf-8") as f:
        f.write(harness.code)
    return target_path


def normalize_oracle_kind(kind: str) -> str:
    """Normalize oracle kind aliases (e.g. 'round_trip' -> 'roundtrip')."""
    if kind == "round_trip":
        return "roundtrip"
    return kind


def validate_oracle_harness_syntax(
    harness: GeneratedOracleHarness,
) -> tuple[bool, list[str]]:
    """Validate generated oracle harness syntax and structural sanity."""
    errors: list[str] = []
    code: str = harness.code
    if not code or not code.strip():
        return False, ["empty harness code"]

    if harness.language.lower() == "python":
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            return False, [f"syntax error: {exc}"]
        else:
            top_defs = {
                node.name
                for node in tree.body
                if isinstance(node, ast.FunctionDef)
            }
            primary = getattr(harness, "primary_func", None)
            if primary and primary in top_defs and '# fake stub' in code:
                errors.append(f"stub function {primary!r} shadows target")
            for name in top_defs:
                if name.startswith("test_") and primary and primary in name:
                    continue
                if '# fake stub' in code and name == primary:
                    errors.append(f"fake stub for {name!r}")
        return (len(errors) == 0), errors

    # C / Rust / Go checks: balanced braces and non-empty content.
    depth = 0
    for ch in code:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append("unbalanced closing brace")
                break
    if depth != 0:
        errors.append("unbalanced braces")
    if not code.strip():
        errors.append("empty harness code")
    return (len(errors) == 0), errors
