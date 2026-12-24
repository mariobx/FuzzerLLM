"""Module for testing HTML report generation, OSS-Fuzz compliance, and CLI wiring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.export.html_report import render_html_report, write_html_report
from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_project_yaml,
)
from fuzzer_llm.verification.oss_fuzz_compliance import validate_oss_fuzz_bundle


def test_html_report_escapes_xss_and_has_no_cdn(tmp_path: Path) -> None:
    malicious_id = "<script>alert(1)</script>"
    target_dir = tmp_path / malicious_id
    target_dir.mkdir(parents=True)
    (target_dir / "reports").mkdir()

    (tmp_path / "metadata_index.json").write_text(json.dumps({"targets": [malicious_id]}))
    (target_dir / "reports" / "quality_score.json").write_text(json.dumps({"tier": "GOLD", "score": 95.0}))
    (target_dir / "reports" / "static_checks.json").write_text(json.dumps({"language": "cpp"}))

    html_content = render_html_report(tmp_path)

    assert malicious_id not in html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_content
    assert "http://" not in html_content
    assert "https://" not in html_content

    out_file = tmp_path / "report.html"
    write_html_report(tmp_path, out_file)
    assert out_file.exists()
    assert "&lt;script&gt;" in out_file.read_text()


@pytest.mark.parametrize("lang, harness_content, build_content", [
    ("c", "LLVMFuzzerTestOneInput", "$CC $CFLAGS harness.c $LIB_FUZZING_ENGINE -o $OUT/fuzz"),
    ("cpp", 'extern "C" { LLVMFuzzerTestOneInput }', "$CXX $CXXFLAGS harness.cpp $LIB_FUZZING_ENGINE -o $OUT/fuzz"),
    ("python", "atheris.Setup(); TestOneInput()", "compile_python_fuzzer harness.py $OUT/fuzz"),
    ("rust", "fuzz_target!(...)", "cargo fuzz build --release && cp fuzz/target/release/fuzz $OUT/"),
    ("go", "func Fuzz(f *testing.F)", "compile_native_go_fuzzer example.com/fuzz FuzzFuzzTarget fuzz"),
    ("js", "fuzz()", "compile_javascript_fuzzer harness.js $OUT/fuzz"),
])
def test_oss_fuzz_pack_passes_compliance_validator(
    tmp_path: Path, lang: str, harness_content: str, build_content: str
) -> None:
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    oss_dir = bundle_dir / "oss_fuzz"
    oss_dir.mkdir()

    oss_dir.joinpath("project.yaml").write_text(render_project_yaml(lang))
    oss_dir.joinpath("Dockerfile").write_text(render_dockerfile(lang))
    oss_dir.joinpath("build.sh").write_text(f"#!/bin/bash -eu\n{build_content}")

    harness_name = {
        "c": "harness.c",
        "cpp": "harness.cpp",
        "python": "harness.py",
        "rust": "harness.rs",
        "go": "harness_test.go",
        "js": "harness.js",
    }[lang]
    (bundle_dir / harness_name).write_text(harness_content)

    report = validate_oss_fuzz_bundle(bundle_dir, lang)
    assert report.compliant is True


def test_oss_fuzz_compliance_fails_on_hardcoded_sanitizer(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "bad_bundle"
    bundle_dir.mkdir()
    oss_dir = bundle_dir / "oss_fuzz"
    oss_dir.mkdir()

    oss_dir.joinpath("project.yaml").write_text(render_project_yaml("c"))
    oss_dir.joinpath("Dockerfile").write_text(render_dockerfile("c"))
    # Hardcoded sanitizer error
    oss_dir.joinpath("build.sh").write_text("#!/bin/bash -eu\n$CC -fsanitize=address harness.c -o $OUT/fuzz")
    (bundle_dir / "harness.c").write_text("LLVMFuzzerTestOneInput")

    report = validate_oss_fuzz_bundle(bundle_dir, "c")
    assert report.compliant is False
    assert any(i.code == "HARDCODED_SANITIZER" for i in report.issues)


def test_cli_registers_audit_and_diff() -> None:
    runner = CliRunner()
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "audit" in help_result.output.lower()
    assert "diff" in help_result.output.lower()

    fuzz_result = runner.invoke(app, ["fuzz", "--help"])
    assert fuzz_result.exit_code == 0
    assert "--sarif" in fuzz_result.output
    assert "--export-sarif" in fuzz_result.output
    assert "--html-report" in fuzz_result.output
    assert "--ci-pack" in fuzz_result.output
