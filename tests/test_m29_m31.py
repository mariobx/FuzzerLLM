"""Unit and integration tests for M29-M31 modules and CLI options."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from typer.testing import CliRunner

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.backends.go.validator import validate_go_code
from fuzzer_llm.cli.app import app
from fuzzer_llm.export.bundle_exporter import export_bundle
from fuzzer_llm.ingestion.constraints import analyze_target_constraints
from fuzzer_llm.ingestion.dict_miner import merge_dict_tokens, mine_dict_tokens
from fuzzer_llm.ir.harness_spec import HarnessSpec, SeedInputSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport
from fuzzer_llm.verification.quality_scorer import score_harness_quality


def test_dict_miner_extracts_and_filters_tokens() -> None:
    sym = SimpleNamespace(
        source_code=(
            'if data.startswith(b"MAGIC"):\n'
            '    x = 0xDEADBEEF\n'
            '    if key == "header_v2":\n'
            '        msg = "this is long prose sentence with spaces"\n'
            '        flag = "true"\n'
            '        num = "12345"\n'
        )
    )
    tokens = mine_dict_tokens(sym, helper_context='if prefix == "HDR:" { return }')
    assert "MAGIC" in tokens
    assert "0xDEADBEEF" in tokens
    assert "header_v2" in tokens
    assert "HDR:" in tokens
    assert "true" not in tokens
    assert "12345" not in tokens
    assert not any("long prose" in t for t in tokens)


def test_merge_dict_tokens_order_dedupe_and_cap() -> None:
    merged = merge_dict_tokens(["alpha", "beta", "alpha"], ["beta", "gamma", "delta"], max_total=3)
    assert merged == ["alpha", "beta", "gamma"]


def test_quality_scorer_high_and_penalties() -> None:
    spec_good = HarnessSpec(
        target_id="cjson.c:cJSON_Parse",
        language="c",
        engine="libfuzzer",
        target_import_or_header="cJSON.h",
        target_callable="cJSON_Parse",
        invariants=["roundtrip preserves valid JSON"],
        seed_inputs=[
            SeedInputSpec(name="obj", content_utf8="{}"),
            SeedInputSpec(name="arr", content_utf8="[1,2]"),
        ],
        dict_tokens=["{", "}", "null"],
    )
    report_good = StaticAuditReport(
        language="c",
        engine="libfuzzer",
        overall_status="CLEAN",
        calls_target=True,
        has_assertions=True,
        error_count=0,
        warning_count=0,
    )
    constraints = SimpleNamespace(roundtrip_pair="cJSON_PrintUnformatted")
    code_good = (
        "if (size < 2) return 0;\n"
        "cJSON *p = cJSON_Parse(buf);\n"
        "if (p) { char *out = cJSON_PrintUnformatted(p); assert(out != NULL); cJSON_Delete(p); }\n"
    )
    good = score_harness_quality(spec_good, code_good, report_good, constraints)
    assert good.p1_oracle == 25.0
    assert good.p2_protocol == 25.0
    assert good.p3_bounds == 25.0
    assert good.total >= 95.0
    assert good.findings == []

    spec_weak = spec_good.model_copy(
        update={
            "seed_inputs": [SeedInputSpec(name="only", content_utf8="{}")],
            "dict_tokens": ["{", "}"],
            "invariants": [],
        }
    )
    code_weak = (
        "cJSON *p = cJSON_Parse((const char *)data);\n"
        "assert True\n"
        "t.Skip()\n"
    )
    weak = score_harness_quality(spec_weak, code_weak, report_good, constraints)
    assert "missing_cjson_delete" in weak.findings
    assert "go_t_skip_in_fuzz" in weak.findings
    assert "unsafe_c_str_cast" in weak.findings
    assert "few_seeds" in weak.findings
    assert "few_dict_tokens" in weak.findings
    assert "no_size_guard" in weak.findings
    assert weak.total < good.total


def test_constraints_roundtrip_cleanup_cpp_ctor_and_errors(tmp_path: Path) -> None:
    hdr = tmp_path / "INIReader.h"
    hdr.write_text(
        "class INIReader {\n"
        "public:\n"
        "    explicit INIReader(\n"
        "        const std::string& filename);\n"
        "    INIReader(const char* buffer, size_t buffer_size);\n"
        "};\n",
        encoding="utf-8",
    )
    parse_sym = SimpleNamespace(
        target_id="cJSON.c:cJSON_Parse",
        name="cJSON_Parse",
        qualname="cJSON_Parse",
        language="c",
        file_path="cJSON.c",
        is_exported=True,
        source_code="if (size < 4) return NULL; return malloc(8);",
        signature="cJSON *cJSON_Parse(const char *value)",
    )
    print_sym = SimpleNamespace(
        target_id="cJSON.c:cJSON_PrintUnformatted",
        name="cJSON_PrintUnformatted",
        qualname="cJSON_PrintUnformatted",
        language="c",
        file_path="cJSON.c",
        is_exported=True,
        source_code="",
        signature="char *cJSON_PrintUnformatted(const cJSON *item)",
    )
    del_sym = SimpleNamespace(
        target_id="cJSON.c:cJSON_Delete",
        name="cJSON_Delete",
        qualname="cJSON_Delete",
        language="c",
        file_path="cJSON.c",
        is_exported=True,
        source_code="",
        signature="void cJSON_Delete(cJSON *item)",
    )
    ckg = SimpleNamespace(
        symbols={
            parse_sym.target_id: parse_sym,
            print_sym.target_id: print_sym,
            del_sym.target_id: del_sym,
        }
    )
    c_constraints = analyze_target_constraints(parse_sym, ckg, tmp_path)
    assert c_constraints.roundtrip_pair == "cJSON_PrintUnformatted"
    assert any("cJSON_Delete" in p for p in c_constraints.cleanup_pairs)
    assert any("free(ptr)" in p for p in c_constraints.cleanup_pairs)
    assert c_constraints.suggested_size_guard == 4
    block = c_constraints.format_prompt_block()
    assert "cJSON_PrintUnformatted" in block
    assert "size >= 4" in block

    cpp_sym = SimpleNamespace(
        target_id="INIReader.cpp:INIReader.Get",
        name="Get",
        qualname="INIReader.Get",
        language="cpp",
        file_path="INIReader.cpp",
        is_exported=True,
        source_code="return new char[1];",
        signature="std::string Get(const std::string& section)",
    )
    cpp_constraints = analyze_target_constraints(cpp_sym, SimpleNamespace(symbols={}), tmp_path)
    assert any("INIReader( const std::string& filename);" in h for h in cpp_constraints.constructor_hints)
    assert any("new -> delete" in p for p in cpp_constraints.cleanup_pairs)
    assert "constructor_hints" in cpp_constraints.format_prompt_block()

    py_sym = SimpleNamespace(
        target_id="mod.py:loads",
        name="loads",
        qualname="loads",
        language="python",
        file_path="mod.py",
        is_exported=True,
        source_code="raise ValueError('bad')\nraise Exception('nope')\nraise KeyError('k')\nopen('x')",
        signature="def loads(s: str)",
    )
    py_constraints = analyze_target_constraints(py_sym, SimpleNamespace(symbols={}), tmp_path)
    assert py_constraints.error_types == ["ValueError", "KeyError"]
    assert "use with-statement" in py_constraints.cleanup_pairs


def test_bundle_exporter_oss_fuzz_manifest_and_dict_escape(tmp_path: Path) -> None:
    spec_go = HarnessSpec(
        target_id="pkg.go:Read",
        language="go",
        engine="testing-f",
        target_import_or_header=".",
        target_callable="Read",
        harness_body="_, _ = Read(strings.NewReader(string(data)))",
        seed_inputs=[SeedInputSpec(name="empty", content_utf8="A=B")],
        dict_tokens=["KEY", "bad\x00\xff"],
    )
    report_go = StaticAuditReport(
        language="go",
        engine="testing-f",
        overall_status="CLEAN",
        calls_target=True,
        error_count=0,
        warning_count=0,
    )
    out_go = export_bundle(
        tmp_path / "go_bundle",
        spec_go,
        [EmittedFile(rel_path="fuzz_test.go", content="package p\n")],
        report_go,
        quality_score={"total": 82.5, "p1_oracle": 20.0},
        oracle_mode="roundtrip",
    )
    qscore_json = json.loads((out_go / "reports" / "quality_score.json").read_text(encoding="utf-8"))
    assert qscore_json["total"] == 82.5
    manifest = json.loads((out_go / "seeds_manifest.json").read_text(encoding="utf-8"))
    assert manifest == [{"file": "seeds/seed_000.txt", "name": "empty", "kind": "txt", "size_bytes": 3}]
    yaml_go = (out_go / "oss_fuzz" / "project.yaml").read_text(encoding="utf-8")
    assert "language: go" in yaml_go
    assert "  - address" in yaml_go
    assert "undefined" not in yaml_go
    dict_text = (out_go / "fuzz.dict").read_text(encoding="utf-8")
    assert r'"bad\x00\xFF"' in dict_text
    report_md = (out_go / "reports" / "target_report.md").read_text(encoding="utf-8")
    assert "**Oracle Mode:** `roundtrip`" in report_md
    assert "82.5/100" in report_md

    spec_cpp = spec_go.model_copy(update={"target_id": "a.cpp:Parse", "language": "cpp", "engine": "libfuzzer"})
    out_cpp = export_bundle(
        tmp_path / "cpp_bundle",
        spec_cpp,
        [EmittedFile(rel_path="harness.cc", content="int x = 0;\n")],
        report_go.model_copy(update={"language": "cpp", "engine": "libfuzzer"}),
    )
    yaml_cpp = (out_cpp / "oss_fuzz" / "project.yaml").read_text(encoding="utf-8")
    assert "language: c++" in yaml_cpp
    assert "  - undefined" in yaml_cpp


def test_go_validator_skip_warning_and_dedup() -> None:
    spec = HarnessSpec(
        target_id="pkg.go:Parse",
        language="go",
        engine="testing-f",
        target_import_or_header=".",
        target_callable="Parse",
        harness_body="if len(data) > 100 { t.Skip() }\nParse(data)",
    )
    conditional = (
        "package p\n"
        'import "testing"\n'
        "func FuzzParse(f *testing.F) {\n"
        "  f.Fuzz(func(t *testing.T, data []byte) {\n"
        "    if len(data) > 100 { t.Skip() }\n"
        "    Parse(data)\n"
        "  })\n"
        "}\n"
    )
    rep_cond = validate_go_code(spec, conditional)
    issues = [i for s in rep_cond.steps for i in s.issues]
    assert any(i.code == "go_skip_in_fuzz" and i.severity == "warning" for i in issues)
    assert rep_cond.error_count == 0

    unconditional = (
        "package p\n"
        'import "testing"\n'
        "func FuzzParse(f *testing.F) {\n"
        "  f.Fuzz(func(t *testing.T, data []byte) { t.Skip(); Parse(data) })\n"
        "}\n"
    )
    rep_uncond = validate_go_code(spec, unconditional)
    issues_u = [i for s in rep_uncond.steps for i in s.issues]
    assert any(i.code == "forbidden_calls" for i in issues_u)
    assert not any(i.code == "go_skip_in_fuzz" for i in issues_u)


def test_cli_oracle_mode_validation(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["fuzz", "--src-dir", str(tmp_path), "--model", "local/test", "--oracle-mode", "bogus"],
    )
    assert res.exit_code == 2
    assert "invalid --oracle-mode" in res.output
