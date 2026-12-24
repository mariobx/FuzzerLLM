"""Regression tests for emitter fixes uncovered in M32 Round 8."""

from __future__ import annotations

from types import SimpleNamespace

from fuzzer_llm.backends.go.emitter import render_go_source
from fuzzer_llm.backends.js_ts.emitter import render_js_ts_source
from fuzzer_llm.backends.python.emitter import emit_python_files
from fuzzer_llm.ir.harness_spec import HarnessSpec


def test_python_emitter_injects_fdp_and_class_import() -> None:
    spec = HarnessSpec(
        target_id="python:src/semver/version.py:Version.parse:1",
        language="python",
        engine="atheris",
        target_import_or_header="semver.version",
        target_callable="Version.parse",
        harness_body=(
            "s = fdp.ConsumeUnicodeNoSurrogates(64)\n"
            "try:\n"
            "    v = Version.parse(s)\n"
            "except ValueError:\n"
            "    return\n"
            "assert v.major >= 0\n"
        ),
    )
    src = emit_python_files(spec)[0].content
    assert "    from semver.version import Version" in src
    assert "    fdp = atheris.FuzzedDataProvider(data)" in src

    spec_with_fdp = spec.model_copy(
        update={
            "harness_body": (
                "fdp = atheris.FuzzedDataProvider(data)\n"
                "semver.version.Version.parse(fdp.ConsumeUnicodeNoSurrogates(8))\n"
            )
        }
    )
    src2 = emit_python_files(spec_with_fdp)[0].content
    assert src2.count("fdp = atheris.FuzzedDataProvider(data)") == 1
    assert "from semver.version import Version" not in src2


def test_go_emitter_uses_in_package_for_bare_local_calls() -> None:
    spec = HarnessSpec(
        target_id="go:gjson.go:Get:1",
        language="go",
        engine="testing-f",
        target_import_or_header=".",
        target_callable="Get",
        harness_body='_ = Get("{}", string(data))',
    )
    sym = SimpleNamespace(source_code="package gjson\nfunc Get(json, path string) Result {}", abs_path="/repo/gjson.go")
    src = render_go_source(spec, symbol=sym)
    assert "package gjson\n" in src
    assert "package gjson_test" not in src

    spec_ext = spec.model_copy(
        update={
            "target_import_or_header": "example.com/gjson",
            "target_callable": "gjson.Get",
            "harness_body": '_ = gjson.Get("{}", string(data))',
        }
    )
    src_ext = render_go_source(spec_ext, symbol=sym)
    assert "package gjson_test\n" in src_ext


def test_js_emitter_strips_single_quoted_fdp_duplicates() -> None:
    spec = HarnessSpec(
        target_id="js:lib/parse.js:parse:1",
        language="js",
        engine="jazzer-js",
        target_import_or_header="./lib/parse",
        target_callable="parse",
        helper_code="const { FuzzedDataProvider } = require('@jazzer.js/core');\nfunction h() { return 1; }",
        harness_body=(
            "const { FuzzedDataProvider } = require('@jazzer.js/core');\n"
            "const p = new FuzzedDataProvider(data);\n"
            "parse(p.consumeRemainingAsString());"
        ),
    )
    src = render_js_ts_source(spec)
    assert src.count("const { FuzzedDataProvider }") == 1
    assert "function h()" in src
