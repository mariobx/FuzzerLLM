"""Offline tests for the harness IR validator and the code emitter."""

from __future__ import annotations

import ast

import pytest

from atheris_llm.code_generation.harness_emitter import (
    emit_harness_source,
    write_harness_bundle,
)
from atheris_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from atheris_llm.intermediate_representation.harness_spec import (
    AtherisHarnessSpec,
    SeedInputSpec,
)
from atheris_llm.target_ingestion.target_discovery import TargetCandidate

BASE_BODY = "fdp = atheris.FuzzedDataProvider(data)\nparse(fdp.ConsumeBytes(8))\n"

ALL_STRATEGIES = [
    "stateless_function",
    "stateful_class",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]


def make_spec(**overrides) -> AtherisHarnessSpec:
    fields = {
        "target_id": "mypkg.parser:parse",
        "target_import_module": "mypkg.parser",
        "target_callable": "parse",
        "test_one_input_body": BASE_BODY,
    }
    fields.update(overrides)
    return AtherisHarnessSpec(**fields)


def make_candidate() -> TargetCandidate:
    return TargetCandidate(
        target_id="mypkg.parser:parse",
        slug="mypkg_parser_parse",
        entity_type="function",
        name="parse",
        file_path="mypkg/parser.py",
        module_import="mypkg.parser",
        source_root="src",
        signature="def parse(data):",
        code="def parse(data):\n    return data",
        context_code="def parse(data):\n    return data",
    )


def _codes(result) -> list[str]:
    return [issue.code for issue in result.issues]


def _messages(result, code: str) -> list[str]:
    return [issue.message for issue in result.issues if issue.code == code]


def test_canonical_hash_ignores_volatility_fields():
    spec = make_spec()
    base = spec.canonical_hash()

    with_reason = spec.model_copy(update={"ineligibility_reason": "needs network"})
    assert with_reason.canonical_hash() == base

    with_inv = spec.model_copy(update={"invariants": ["parse must not raise"]})
    assert with_inv.canonical_hash() == base


def test_canonical_hash_changes_on_code_edits():
    spec = make_spec()
    base = spec.canonical_hash()

    helper_edited = spec.model_copy(update={"helper_code": "def warm():\n    pass"})
    assert helper_edited.canonical_hash() != base

    body_edited = spec.model_copy(update={"test_one_input_body": "parse(data)"})
    assert body_edited.canonical_hash() != base


def test_rule_1_syntax_error():
    result = validate_harness_spec(make_spec(helper_code="def broken(::"))
    assert result.is_valid is False
    assert "syntax_error" in _codes(result)


def test_rule_2_subprocess_alias():
    spec = make_spec(helper_code="import subprocess as sp\nsp.run(['ls'])")
    result = validate_harness_spec(spec)
    assert result.is_valid is False
    assert any("subprocess" in m for m in _messages(result, "forbidden_construct"))


def test_rule_2_pip_install():
    spec = make_spec(helper_code='CMD = "pip install requests"\n')
    result = validate_harness_spec(spec)
    assert any("pip" in m.lower() for m in _messages(result, "forbidden_construct"))


def test_rule_3_bare_except():
    body = "try:\n    parse(data)\nexcept:\n    pass\n"
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert any("bare" in m for m in _messages(result, "swallowed_exception"))


def test_rule_3_broad_except_swallowed():
    body = "try:\n    parse(data)\nexcept Exception:\n    pass\n"
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert "swallowed_exception" in _codes(result)


def test_rule_4_forbidden_expected_exceptions():
    result = validate_harness_spec(make_spec(expected_exceptions=["Exception"]))
    assert "forbidden_expected_exception" in _codes(result)


def test_rule_5_fatal_exception_handler():
    body = "try:\n    parse(data)\nexcept MemoryError:\n    return\n"
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert "swallowed_fatal_exception" in _codes(result)


def test_rule_6_invalid_fdp_method():
    body = "fdp = atheris.FuzzedDataProvider(data)\nfdp.ConsumeStr(4)\nparse(data)\n"
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert "invalid_fdp_method" in _codes(result)


def test_rule_7_sys_maxsize():
    spec = make_spec(helper_code="import sys\nLIMIT = sys.maxsize\n")
    result = validate_harness_spec(spec)
    assert "sys_maxsize" in _codes(result)


def test_rule_8_target_not_called():
    body = "fdp = atheris.FuzzedDataProvider(data)\n_ = fdp.ConsumeBytes(4)\n"
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert "target_not_called" in _codes(result)
    assert result.calls_target is False


def test_rule_9_patch_targets_target_itself():
    body = (
        "from unittest import mock\n"
        "fdp = atheris.FuzzedDataProvider(data)\n"
        "with mock.patch('mypkg.parser.parse'):\n"
        "    parse(fdp.ConsumeBytes(4))\n"
    )
    result = validate_harness_spec(make_spec(test_one_input_body=body))
    assert "patched_target" in _codes(result)


def test_rule_10_multi_statement_extra_imports():
    result = validate_harness_spec(make_spec(extra_imports=["import os; import sys"]))
    assert "invalid_extra_import" in _codes(result)


def test_rule_11_custom_mutator_wrong_arg_count():
    spec = make_spec(
        strategy="custom_mutator",
        helper_code="def CustomMutator(a, b):\n    return a\n",
    )
    result = validate_harness_spec(spec)
    assert "missing_custom_mutator" in _codes(result)


@pytest.mark.parametrize("strategy", ALL_STRATEGIES)
def test_emit_harness_source_parses_for_every_strategy(strategy):
    overrides = {}
    if strategy == "stateful_class":
        overrides = {
            "class_name": "Parser",
            "target_callable": "Parser",
            "test_one_input_body": (
                "fdp = atheris.FuzzedDataProvider(data)\n"
                "obj = Parser(fdp.ConsumeInt(4))\n"
            ),
        }
    elif strategy == "custom_mutator":
        overrides = {"helper_code": "def CustomMutator(a, b, c):\n    return a\n"}

    spec = make_spec(strategy=strategy, **overrides)
    source = emit_harness_source(spec, make_candidate())

    ast.parse(source)
    assert "def TestOneInput(data: bytes) -> None:" in source
    assert "atheris.Fuzz()" in source


def test_emit_async_coroutine_uses_persistent_loop():
    spec = make_spec(strategy="async_coroutine")

    source = emit_harness_source(spec, make_candidate())

    assert "import asyncio" in source
    assert "_LOOP = asyncio.new_event_loop()" in source
    ast.parse(source)


def test_emit_custom_mutator_wires_mutator_into_setup():
    spec = make_spec(
        strategy="custom_mutator",
        helper_code="def CustomMutator(a, b, c):\n    return a\n",
    )

    source = emit_harness_source(spec, make_candidate())

    assert "custom_mutator=CustomMutator" in source
    ast.parse(source)


def test_write_harness_bundle(tmp_path):
    spec = make_spec(
        seed_inputs=[
            SeedInputSpec(name="../../evil", content_hex="00ff10"),
            SeedInputSpec(name="hello", content_utf8="hi"),
        ],
        dict_tokens=['say "hi"', "back\\slash"],
    )

    result = write_harness_bundle(spec, make_candidate(), tmp_path / "bundle")

    harness = result["harness"]
    assert harness.name == "atheris_harness.py"
    ast.parse(harness.read_text(encoding="utf-8"))

    seeds_dir = result["seeds_dir"]
    names = sorted(p.name for p in seeds_dir.iterdir())
    assert names == ["evil.bin", "hello.bin"]
    assert all(".." not in name for name in names)
    assert (seeds_dir / "evil.bin").read_bytes() == bytes.fromhex("00ff10")
    assert (seeds_dir / "hello.bin").read_bytes() == b"hi"

    dict_text = result["dict_path"].read_text(encoding="utf-8")
    assert '"say \\"hi\\""' in dict_text
    assert '"back\\\\slash"' in dict_text