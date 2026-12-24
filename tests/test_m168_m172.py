from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.verification.crash_to_sarif import build_crash_sarif, export_run_crashes_sarif


def test_audit_bundles_and_set_contact_cli(tmp_path: Path) -> None:
    b1 = tmp_path / "b1"
    oss = b1 / "oss_fuzz"
    oss.mkdir(parents=True)
    (b1 / "fuzz_target.c").write_text("int main(void) { return 0; }\n")
    (b1 / "seeds").mkdir()
    (b1 / "seeds" / "s1").write_text("seed\n")
    (oss / "project.yaml").write_text(
        "homepage: https://example.org\n"
        "language: c\n"
        "main_repo: https://github.com/org/r\n"
        "primary_contact: a@example.com\n"
    )
    (oss / "Dockerfile").write_text("FROM gcr.io/oss-fuzz-base/base-builder\nCOPY build.sh $SRC/\n")
    (oss / "build.sh").write_text("#!/bin/bash\necho $OUT\n")

    runner = CliRunner()
    result = runner.invoke(app, ["set-contact", str(tmp_path), "sec@real.org"])
    assert result.exit_code == 0
    assert "updated_project_yaml: 1" in result.stdout

    result = runner.invoke(app, ["audit-bundles", str(tmp_path)])
    assert result.exit_code == 0
    assert "clean_bundles: 1/1" in result.stdout


def test_build_crash_sarif_skips_fp() -> None:
    real_finding = {
        "is_likely_false_positive": False,
        "top_frame_location": "/src/foo.c:12:4",
        "confidence": "high",
    }
    harness_fp = {
        "is_likely_false_positive": True,
        "top_frame_location": "/src/harness.c:1:1",
    }

    results = build_crash_sarif([real_finding, harness_fp])
    assert len(results["runs"]) == 1
    run = results["runs"][0]
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["level"] == "error"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "foo.c"
    assert loc["region"]["startLine"] == 12

    results_with_fp = build_crash_sarif([real_finding, harness_fp], include_false_positives=True)
    assert len(results_with_fp["runs"]) == 1
    run_with_fp = results_with_fp["runs"][0]
    assert len(run_with_fp["results"]) == 2


def test_export_run_crashes_sarif(tmp_path: Path) -> None:
    bundle = tmp_path / "b1"
    reports = bundle / "reports"
    reports.mkdir(parents=True)
    finding = {
        "signature_hash": "abc123",
        "error_kind": "heap-buffer-overflow",
        "confidence": "high",
        "is_likely_false_positive": False,
        "top_frame_location": "/src/x.c:5",
    }
    (reports / "crash_validation.json").write_text(json.dumps(finding))

    out_file = tmp_path / "out.sarif"
    assert export_run_crashes_sarif(tmp_path, out_file) == 1
    content = out_file.read_text()
    assert '"version": "2.1.0"' in content
