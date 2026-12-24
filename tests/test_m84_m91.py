from __future__ import annotations

import ast
import json
from pathlib import Path

from fuzzer_llm.export.custom_mutator import (
    render_aflpp_c_mutator,
    render_aflpp_python_mutator,
)
from fuzzer_llm.export.grammar_automaton import (
    build_grammar_automaton,
    write_grammar_automaton,
)
from fuzzer_llm.export.proto_mutator import (
    render_lpm_harness_stub,
    render_proto_schema,
)
from fuzzer_llm.ingestion.grammar_dict import (
    build_structured_dict,
    write_structured_dict,
)
from fuzzer_llm.ingestion.grammar_extractor import (
    extract_grammar_from_source,
    render_bnf,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec

SRC = 'const char *a = "GET"; const char *b = "POST"; const char *c = "%s"; const char *d = "{}";'


def test_extract_grammar_from_source():
    g = extract_grammar_from_source(SRC, language="c", target_id="http")
    assert "GET" in g.terminals
    assert "POST" in g.terminals
    assert "{" in g.terminals
    assert "}" in g.terminals
    assert "%s" not in g.terminals
    assert "GET" in render_bnf(g)
    assert extract_grammar_from_source("").rules == []


def test_render_proto_schema_and_stub():
    spec = HarnessSpec(
        target_id="t1",
        language="c",
        target_import_or_header="http.h",
        target_callable="parse_req",
        harness_body="parse_req(data);",
    )
    g = extract_grammar_from_source(SRC, language="c", target_id="http")
    proto = render_proto_schema(spec, g)
    assert 'syntax = "proto2";' in proto
    assert "message FuzzInput" in proto
    assert "enum GrammarToken" in proto
    stub = render_lpm_harness_stub(spec)
    assert "DEFINE_PROTO_FUZZER" in stub
    assert "parse_req" in stub


def test_render_aflpp_mutators():
    py_mut = render_aflpp_python_mutator(["GET", "POST"])
    ast.parse(py_mut)
    assert "init" in py_mut
    assert "fuzz" in py_mut
    assert "deinit" in py_mut
    assert "del buf[max_size:]" in py_mut
    c_mut = render_aflpp_c_mutator(["GET", "POST"])
    assert "afl_custom_fuzz" in c_mut


def test_build_and_write_grammar_automaton(tmp_path: Path):
    g = extract_grammar_from_source(SRC, language="c", target_id="http")
    auto = build_grammar_automaton(g)
    assert auto["format"] == "gramatron-lite-v1"
    assert 0 in auto["states"]
    assert 1 in auto["states"]
    assert auto["transitions"]
    out = write_grammar_automaton(g, tmp_path / "g.json")
    data = json.loads(Path(out).read_text())
    assert data is not None


def test_build_structured_dict(tmp_path: Path):
    g = extract_grammar_from_source(SRC, language="c", target_id="http")
    lines = build_structured_dict(
        g,
        extra_tokens=["a\\b", 'c"d', "e\x00f", "", "x" * 60],
    )
    assert any("\\\\" in ln for ln in lines)
    assert any('\\"' in ln for ln in lines)
    assert any("\\x00" in ln for ln in lines)
    assert not any(ln.endswith('""') for ln in lines)
    assert not any("x" * 60 in ln for ln in lines)
    out = write_structured_dict(lines, tmp_path / "fuzz.dict")
    text = Path(out).read_text(encoding="utf-8")
    assert text is not None
