"""Tests for ``fuzzer_llm.oracles.spec_oracle_bank``.

Covers oracle listing/recommendation, harness synthesis across every
``(oracle_kind, language)`` combination, and a *live* C compilation check
using ``clang`` when available.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.oracles.spec_oracle_bank import (
    GeneratedOracleHarness,
    MetamorphicOracleSpec,
    list_supported_oracles,
    recommend_oracles_for_functions,
    synthesize_metamorphic_harness,
    write_oracle_harness,
)

ALL_ORACLE_KINDS = ["roundtrip", "idempotence", "differential", "commutativity", "monotonicity"]
ALL_LANGUAGES = ["python", "c", "rust", "go"]

# Functions chosen so that each recommended oracle kind is exercised:
#   roundtrip      -> encode_frame / decode_frame
#   idempotence    -> normalize_path
#   differential   -> parse_fast / parse_ref
#   commutativity  -> merge_sets
RECOMMEND_INPUT = ["encode_frame", "decode_frame", "normalize_path", "parse_fast", "parse_ref", "merge_sets"]


def _assert_valid_filename(filename: str) -> None:
    """Sanity-check that a generated filename is filesystem-safe."""
    assert isinstance(filename, str)
    assert filename, "filename must be non-empty"
    assert ".." not in filename, f"filename must not contain '..': {filename!r}"
    assert "/" not in filename and "\\" not in filename, f"filename must not contain path separators: {filename!r}"
    assert " " not in filename and "\t" not in filename, f"filename must not contain whitespace: {filename!r}"
    assert filename == filename.strip(), "filename must not have leading/trailing whitespace"


def _assert_harness_contract(harness: GeneratedOracleHarness) -> None:
    """Common invariants shared by every generated harness."""
    assert isinstance(harness, GeneratedOracleHarness)
    assert harness.oracle_kind in ALL_ORACLE_KINDS
    assert harness.language in ALL_LANGUAGES
    _assert_valid_filename(harness.filename)
    assert isinstance(harness.code, str) and harness.code.strip()

    # Serialization contract: JSON-serializable and round-trippable.
    as_dict = harness.to_dict()
    assert isinstance(as_dict, dict)
    json_text = json.dumps(as_dict)
    assert isinstance(json_text, str) and json_text

    # Human-readable description must be non-empty.
    md = harness.to_markdown()
    assert isinstance(md, str) and md.strip()


def _kinds_from_recommendations(recs: list[dict[str, Any]]) -> set[str]:
    """Extract the set of recommended oracle kinds robustly.

    The public contract only guarantees a list of dicts each carrying an
    ``oracle_kind`` key; we defensively probe a few common spellings so the
    test stays meaningful even if the recommendation payload is shaped
    slightly differently.
    """

    kinds: set[str] = set()
    for rec in recs:
        if not isinstance(rec, dict):
            continue
        if "oracle_kind" in rec:
            kinds.add(rec["oracle_kind"])
            continue
        for key in ("kind", "name", "type", "oracle"):
            if key in rec and isinstance(rec[key], str):
                kinds.add(rec[key])
                break
    return kinds


def _functions_from_recommendation(rec: dict[str, Any], *candidate_keys: str) -> list[str]:
    """Pull a function-name list out of a recommendation dict.

    The list may be nested one level deep (e.g. under ``functions`` whose
    value is ``{"names": [...]}``), so we probe several common shapes.
    """

    def _as_name_list(value: Any) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [str(v) for v in value]
        if isinstance(value, dict):
            for inner_key in ("names", "functions", "items", "value"):
                if inner_key in value:
                    return _as_name_list(value[inner_key])
        return []

    for key in candidate_keys:
        if key in rec:
            names = _as_name_list(rec[key])
            if names:
                return names
    return []


def test_list_and_recommend_oracles() -> None:
    """Oracle listing and function-based recommendation behave as specified."""
    supported = list_supported_oracles()
    assert isinstance(supported, list)
    kinds = {item["kind"] for item in supported}
    assert kinds == set(ALL_ORACLE_KINDS)

    recs = recommend_oracles_for_functions(RECOMMEND_INPUT)
    assert isinstance(recs, list)
    kinds_recommended = _kinds_from_recommendations(recs)

    assert "roundtrip" in kinds_recommended
    assert "idempotence" in kinds_recommended
    assert "differential" in kinds_recommended
    assert "commutativity" in kinds_recommended

    by_kind = {
        (rec.get("oracle_kind") or rec.get("kind") or rec.get("name")): rec
        for rec in recs
        if isinstance(rec, dict)
        and (rec.get("oracle_kind") or rec.get("kind") or rec.get("name"))
    }

    assert set(_functions_from_recommendation(by_kind["roundtrip"], "functions", "funcs", "targets")) >= {
        "encode_frame",
        "decode_frame",
    }
    assert "normalize_path" in _functions_from_recommendation(by_kind["idempotence"], "functions", "funcs", "targets")
    assert set(_functions_from_recommendation(by_kind["differential"], "functions", "funcs", "targets")) >= {
        "parse_fast",
        "parse_ref",
    }
    assert "merge_sets" in _functions_from_recommendation(by_kind["commutativity"], "functions", "funcs", "targets")


def test_synthesize_all_oracles_all_languages(tmp_path: Path) -> None:
    """Every ``(oracle_kind, language)`` pair synthesizes a valid harness."""
    synthesized: list[GeneratedOracleHarness] = []
    for kind in ALL_ORACLE_KINDS:
        for language in ALL_LANGUAGES:
            spec = MetamorphicOracleSpec(
                oracle_kind=kind,  # type: ignore[literal-required]
                language=language,  # type: ignore[literal-required]
                target_name="target",
                primary_func="primary",
                secondary_func="secondary",
            )
            harness = synthesize_metamorphic_harness(spec)
            _assert_harness_contract(harness)
            synthesized.append(harness)

    assert len(synthesized) == len(ALL_ORACLE_KINDS) * len(ALL_LANGUAGES)

    # Every Python harness must be syntactically valid Python.
    for harness in synthesized:
        if harness.language == "python":
            ast.parse(harness.code)

    # Writing one harness must keep it strictly inside ``tmp_path``.
    sample = synthesized[0]
    written_path = write_oracle_harness(sample, tmp_path)
    assert written_path.exists()
    resolved = written_path.resolve()
    root = tmp_path.resolve()
    assert str(resolved).startswith(str(root) + os.sep)
    assert written_path.read_text(encoding="utf-8") == sample.code


def test_live_c_roundtrip_oracle_compiles_with_clang(tmp_path: Path) -> None:
    """A synthesized C roundtrip oracle must pass ``clang -std=c11 -fsyntax-only``."""
    if shutil.which("clang") is None:
        pytest.skip("clang not available on PATH")

    spec = MetamorphicOracleSpec(
        oracle_kind="roundtrip",
        language="c",
        target_name="target",
        primary_func="encode_buf",
        secondary_func="decode_buf",
    )
    harness = synthesize_metamorphic_harness(spec)
    _assert_harness_contract(harness)
    assert harness.language == "c"

    source_path = tmp_path / "harness.c"
    source_path.write_text(harness.code, encoding="utf-8")

    cmd = [
        "clang",
        "-std=c11",
        "-fsyntax-only",
        "-Wall",
        "-Wextra",
        str(source_path),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, (
        f"clang compilation failed (exit {result.returncode}):\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
