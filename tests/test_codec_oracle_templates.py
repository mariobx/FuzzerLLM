"""Deterministic offline unit tests for Wave H M545 codec oracle templates."""

import ast

import pytest

from fuzzer_llm.oracles.codec_oracle_templates import (
    OracleTemplateResult,
    _sanitize,
    render_oracle_template,
)

KINDS = ("round_trip", "idempotent", "differential")
LANGS = ("python", "rust", "c")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("lang", LANGS)
def test_render_all_kinds_and_languages(kind, lang):
    result = render_oracle_template(kind, "codec_sym", lang, secondary_symbol="alt")
    assert isinstance(result, OracleTemplateResult)
    assert result.kind == kind
    assert result.language == lang
    assert len(result.code) > 0
    assert result.invariant


@pytest.mark.parametrize("kind", KINDS)
def test_python_templates_pass_ast_parse(kind):
    result = render_oracle_template(kind, "py_codec", "python")
    ast.parse(result.code)


@pytest.mark.parametrize("kind", KINDS)
def test_rust_templates_contain_check_oracle(kind):
    result = render_oracle_template(kind, "rs_codec", "rust")
    assert "check_" in result.code or "forbid(unsafe_code)" in result.code


@pytest.mark.parametrize("kind", KINDS)
def test_c_templates_have_bounds_guard_and_no_system_calls(kind):
    result = render_oracle_template(kind, "c_codec", "c")
    assert "255" in result.code or "NULL" in result.code
    assert "system(" not in result.code
    assert "socket" not in result.code


def test_sanitize_strips_non_identifier_chars():
    s = _sanitize("foo; import os; #")
    assert ";" not in s and "#" not in s and " " not in s
    assert _sanitize("") == "symbol"
    # Leading digits are stripped by regex, yielding only alpha chars
    assert _sanitize("123abc").isalpha()


def test_hostile_symbol_injection_python_safe():
    hostile = "foo; import os; #"
    result = render_oracle_template("round_trip", hostile, "python")
    ast.parse(result.code)
    assert "import os" not in result.code
    assert ";" not in result.target_symbol


def test_hostile_symbol_injection_rust_safe():
    result = render_oracle_template("idempotent", "bad; sym!", "rust")
    assert "bad" in result.target_symbol or "sym" in result.target_symbol
    assert ";" not in result.code


def test_hostile_symbol_injection_c_safe():
    result = render_oracle_template("differential", "x`rm -rf/", "c")
    assert "`" not in result.target_symbol
    assert "system(" not in result.code


def test_unsupported_language_raises():
    with pytest.raises(ValueError):
        render_oracle_template("round_trip", "s", "java")


def test_to_dict_round_trips():
    r = render_oracle_template("idempotent", "dict_test", "python")
    d = r.to_dict()
    assert d["kind"] == "idempotent"
    assert d["language"] == "python"