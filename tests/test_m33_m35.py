"""Unit and integration tests for M33-M35 hygiene, OSS-Fuzz pack, run summary, and visualizer."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.backends.go.emitter import render_go_source
from fuzzer_llm.backends.python.emitter import emit_python_files
from fuzzer_llm.export.bundle_exporter import export_bundle
from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
    render_summary_card,
)
from fuzzer_llm.ingestion.constraints import _extract_constructor_hints
from fuzzer_llm.ir.harness_spec import HarnessSpec, SeedInputSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport
from fuzzer_llm.multilang_pipeline import MultilangTargetSummary, _write_run_summary
from fuzzer_llm.visualizer.server import create_app


def test_m33_python_dedent_and_go_unused_import_stripper() -> None:
    py_spec = HarnessSpec(
        target_id="py:m.py:f:1",
        language="python",
        engine="atheris",
        target_import_or_header="m",
        target_callable="f",
        harness_body="    x = fdp.ConsumeInt(2)\n    m.f(x)\n",
    )
    py_src = emit_python_files(py_spec)[0].content
    compile(py_src, "atheris_harness.py", "exec")
    assert "    fdp = atheris.FuzzedDataProvider(data)\n    x = fdp.ConsumeInt(2)" in py_src

    go_spec = HarnessSpec(
        target_id="go:gjson.go:Get:1",
        language="go",
        engine="testing-f",
        target_import_or_header=".",
        target_callable="Get",
        extra_imports=["encoding/json", "strings", '_ "embed"'],
        harness_body='_ = Get(strings.TrimSpace(string(data)), "a")',
    )
    go_src = render_go_source(go_spec, symbol=SimpleNamespace(source_code="package gjson\n", abs_path="/g.go"))
    assert '"encoding/json"' not in go_src
    assert '"strings"' in go_src
    assert '_ "embed"' in go_src


def test_m33_cpp_typedef_alias_fallback(tmp_path: Path) -> None:
    hdr = tmp_path / "SimpleIni.h"
    hdr.write_text(
        "typedef CSimpleIniTempl<char> CSimpleIniA;\n",
        encoding="utf-8",
    )
    sym = SimpleNamespace(language="cpp", qualname="CSimpleIniA.LoadData", file_path="SimpleIni.cpp")
    hints = _extract_constructor_hints(sym, tmp_path)
    assert any("typedef CSimpleIniTempl<char> CSimpleIniA;" in h for h in hints)


def test_m34_oss_fuzz_pack_and_run_summary(tmp_path: Path) -> None:
    assert "language: c++" in render_project_yaml("c")
    assert "undefined" not in render_project_yaml("go")
    assert "base-builder-python" in render_dockerfile("python", "tomli")
    assert "compile_native_go_fuzzer" in render_oss_fuzz_build_sh("go", "a_test.go", "get")
    card = render_summary_card(
        "c:a.c:parse",
        "c",
        "libfuzzer",
        "CLEAN",
        "roundtrip",
        {"p1_oracle": 25.0, "p2_protocol": 25.0, "p3_bounds": 20.0, "p4_adequacy": 20.0, "total": 90.0, "findings": []},
        ["{", "}"],
        2,
        "- roundtrip_pair: print",
    )
    assert "| P1 Oracle | 25.0 / 25 | `##########` |" in card
    assert "| **Total** | 90.0 / 100 | `#########." in card
    assert "roundtrip_pair: print" in card

    spec = HarnessSpec(
        target_id="js:lib/parse.js:parse:1",
        language="js",
        engine="jazzer-js",
        target_import_or_header="./lib/parse",
        target_callable="parse",
        harness_body="parse(data.toString());",
        seed_inputs=[SeedInputSpec(name="obj", content_utf8="{}")],
        dict_tokens=["{", "}"],
    )
    report = StaticAuditReport(language="js", engine="jazzer-js", overall_status="CLEAN", calls_target=True)
    bundle = export_bundle(
        tmp_path / "js_lib_parse",
        spec,
        [EmittedFile(rel_path="fuzz_js_lib_parse.js", content="// harness\nmodule.exports.fuzz = () => {};\n")],
        report,
        quality_score={"p1_oracle": 20.0, "p2_protocol": 25.0, "p3_bounds": 20.0, "p4_adequacy": 20.0, "total": 85.0},
        oracle_mode="auto",
        constraints_block="- error_types: SyntaxError",
    )
    assert (bundle / "oss_fuzz" / "Dockerfile").is_file()
    assert (bundle / "oss_fuzz" / "build.sh").is_file()
    assert (bundle / "reports" / "summary_card.md").is_file()

    _write_run_summary(
        tmp_path,
        [
            MultilangTargetSummary(
                target_id="js:lib/parse.js:parse:1",
                slug="js_lib_parse",
                language="js",
                engine="jazzer-js",
                status="completed",
                quality_tier="GOLD",
                static_status="CLEAN",
                quality_score=85.0,
                oracle_mode="auto",
                elapsed_seconds=5.0,
            )
        ],
        oracle_mode="auto",
    )
    rs = json.loads((tmp_path / "run_summary.json").read_text(encoding="utf-8"))
    assert rs["tiers"]["GOLD"] == 1
    assert rs["avg_quality_score"] == 85.0
    assert "js_lib_parse" in (tmp_path / "SUMMARY.md").read_text(encoding="utf-8")


def test_m35_visualizer_serves_multilang_bundle_and_quality(tmp_path: Path) -> None:
    slug = "js_lib_parse"
    spec = HarnessSpec(
        target_id="js:lib/parse.js:parse:1",
        language="js",
        engine="jazzer-js",
        target_import_or_header="./lib/parse",
        target_callable="parse",
        harness_body="parse(data.toString());",
        dict_tokens=["{"],
    )
    report = StaticAuditReport(language="js", engine="jazzer-js", overall_status="CLEAN", calls_target=True)
    export_bundle(
        tmp_path / slug,
        spec,
        [EmittedFile(rel_path="fuzz_js_lib_parse.js", content="// multilang harness\n")],
        report,
        quality_score={"total": 88.0, "p1_oracle": 20.0, "p2_protocol": 25.0, "p3_bounds": 23.0, "p4_adequacy": 20.0},
        oracle_mode="roundtrip",
    )
    (tmp_path / "metadata_index.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "target_id": spec.target_id,
                        "slug": slug,
                        "language": "js",
                        "quality_tier": "GOLD",
                        "static_status": "CLEAN",
                        "quality_score": 88.0,
                        "oracle_mode": "roundtrip",
                    }
                ],
                "filtered_targets": [],
            }
        ),
        encoding="utf-8",
    )

    async def _run() -> None:
        app = create_app(tmp_path)
        async with TestClient(TestServer(app)) as client:
            res = await client.get("/api/tab/1")
            assert res.status == 200
            payload = await res.json()
            assert payload["harness_code"] == "// multilang harness\n"
            assert payload["quality_score"]["total"] == 88.0
            assert payload["oracle_mode"] == "roundtrip"
            assert "base-builder-javascript" in payload["oss_fuzz_dockerfile"]
            assert "language: javascript" in payload["oss_fuzz_yaml"]
            assert "{" in payload["dict_text"]
            assert "Fuzz Harness Card" in payload["summary_card"]
            res_js = await client.get("/static/quality.js")
            assert res_js.status == 200

    asyncio.run(_run())
