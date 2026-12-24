from __future__ import annotations

import pytest

from fuzzer_llm.verification.init_sequence_guard import (
    check_lifecycle_hygiene,
)
from fuzzer_llm.verification.oss_fuzz_linter import (
    lint_oss_fuzz_bundle,
)


def test_lifecycle_c_alloc_free_and_null() -> None:
    dirty_code = "int main() { char *p = malloc(16); return 0; }"
    report = check_lifecycle_hygiene("c", dirty_code)
    assert report.clean is False
    assert report.language == "c"
    assert any(
        finding.rule == "missing_cleanup" for finding in report.findings
    )

    clean_code = "int main() { char *p = malloc(16); free(p); return 0; }"
    clean_report = check_lifecycle_hygiene("c", clean_code)
    assert clean_report.clean is True

    null_code = "int main() { foo_Parse(NULL); return 0; }"
    null_report = check_lifecycle_hygiene("c", null_code)
    assert null_report.clean is False
    assert any(
        finding.rule == "null_handle_arg" for finding in null_report.findings
    )


def test_lifecycle_python_open_close_and_none() -> None:
    dirty_code = "f = open('x')\nprint(f.read())"
    dirty_report = check_lifecycle_hygiene("python", dirty_code)
    assert dirty_report.clean is False
    assert any(
        finding.rule == "missing_cleanup" for finding in dirty_report.findings
    )

    with_code = "with open('x') as f:\n    pass"
    with_report = check_lifecycle_hygiene("python", with_code)
    assert with_report.clean is True

    none_code = "foo_parse(None)"
    none_report = check_lifecycle_hygiene("python", none_code)
    assert none_report.clean is False
    assert any(
        finding.rule == "null_handle_arg" for finding in none_report.findings
    )


def test_oss_fuzz_linter_missing_dir(tmp_path: pytest.TempPathFactory) -> None:
    report = lint_oss_fuzz_bundle(tmp_path)
    assert report.ready_for_pr is False
    assert report.bundle_dir == str(tmp_path)
    assert any(
        issue.rule == "missing_oss_fuzz_dir" for issue in report.issues
    )


def test_oss_fuzz_linter_ready_and_bad_bundle(
    tmp_path: pytest.TempPathFactory,
) -> None:
    bundle = tmp_path / "bundle"
    oss_fuzz = bundle / "oss_fuzz"
    oss_fuzz.mkdir(parents=True)
    (oss_fuzz / "project.yaml").write_text("name: test\n")
    (oss_fuzz / "Dockerfile").write_text(
        "FROM ubuntu:22.04\nRUN curl -sSL https://example.com | sh\n"
    )
    (oss_fuzz / "build.sh").write_text(
        "#!/bin/bash\nmkdir -p /home/alice\n"
    )

    report = lint_oss_fuzz_bundle(bundle)
    assert report.ready_for_pr is False
    assert report.bundle_dir == str(bundle)
    assert any(
        issue.rule == "non_oss_fuzz_base_image" for issue in report.issues
    )
    assert any(
        issue.rule == "unsafe_pipe_to_shell" for issue in report.issues
    )
    assert any(
        issue.rule == "hardcoded_personal_path" for issue in report.issues
    )
    assert any(
        issue.rule == "missing_out_dir" for issue in report.issues
    )
