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


def test_html_report_real_metadata_schema_and_traversal_guard(tmp_path: Path) -> None:
    slug = "cpp_parser"
    target_dir = tmp_path / slug / "reports"
    target_dir.mkdir(parents=True)
    (target_dir / "quality_score.json").write_text(
        json.dumps({"tier": "GOLD", "total": 95.0})
    )
    (target_dir / "static_checks.json").write_text(
        json.dumps({"language": "cpp", "overall_status": "CLEAN", "oracle_mode": "invariant"})
    )

    outside_dir = tmp_path.parent / "secret_target" / "reports"
    outside_dir.mkdir(parents=True, exist_ok=True)
    (outside_dir / "quality_score.json").write_text(json.dumps({"tier": "SILVER", "total": 1.0}))
    (outside_dir / "static_checks.json").write_text(json.dumps({"language": "rust"}))

    (tmp_path / "metadata_index.json").write_text(
        json.dumps(
            {
                "runs": [
                    {"target_id": "cpp:parser", "slug": slug, "language": "cpp"},
                    {"target_id": "evil:escape", "slug": "../secret_target", "language": "rust"},
                ]
            }
        )
    )

    html_content = render_html_report(tmp_path)
    assert "cpp:parser" in html_content
    assert "GOLD" in html_content
    assert "95.00" in html_content
    assert "cpp" in html_content
    assert "CLEAN" in html_content
    assert "evil:escape" not in html_content
    assert "secret_target" not in html_content


def test_sarif_exporter_reads_steps_and_string_findings(tmp_path: Path) -> None:
    from fuzzer_llm.export.sarif_exporter import build_sarif_document, collect_audit_sarif_items

    tdir = tmp_path / "t1" / "reports"
    tdir.mkdir(parents=True)
    (tdir / "static_checks.json").write_text(
        json.dumps(
            {
                "overall_status": "HARNESS_DEFECT",
                "steps": [
                    {
                        "name": "static",
                        "issues": [
                            {
                                "code": "FORBIDDEN_CALL",
                                "severity": "error",
                                "message": "system() banned",
                                "file_path": "harness.c",
                                "line": 7,
                            },
                            {"code": "INFO_NOTE", "severity": "info", "message": "skip me"},
                        ],
                    }
                ],
            }
        )
    )
    (tdir / "quality_score.json").write_text(
        json.dumps({"findings": ["missing_oracle_assert", "weak_seed_diversity"]})
    )

    items = collect_audit_sarif_items(tmp_path)
    assert len(items) == 3
    codes = {i["rule_id"] for i in items}
    assert codes == {"FORBIDDEN_CALL", "missing_oracle_assert", "weak_seed_diversity"}
    static_item = next(i for i in items if i["rule_id"] == "FORBIDDEN_CALL")
    assert static_item["level"] == "error"
    assert static_item["file_path"] == "harness.c"
    assert static_item["line"] == 7

    sarif = build_sarif_document("FuzzerLLM", "0.4.0", items)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3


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
