from __future__ import annotations

import sys
from pathlib import Path

import typer

from fuzzer_llm.cli.verify_cmd import _detect_bundle_language, _find_bundle_dirs
from fuzzer_llm.verification.init_sequence_guard import check_lifecycle_hygiene
from fuzzer_llm.verification.oss_fuzz_linter import lint_oss_fuzz_bundle

_HARNESS_FILES = (
    "atheris_harness.py",
    "fuzz_target.c",
    "fuzz_target.cc",
    "fuzz_target.js",
    "fuzz_target.rs",
)


def lint_oss_fuzz_command(run_dir: Path, strict: bool = False) -> None:
    """Lint OSS-Fuzz bundles under run_dir and report readiness."""
    if not run_dir.is_dir():
        print(f"error: run directory does not exist: {run_dir}", file=sys.stderr)
        raise typer.Exit(code=2)

    bundles = _find_bundle_dirs(run_dir)
    total = len(bundles)
    ready = 0

    for bundle in bundles:
        rep = lint_oss_fuzz_bundle(bundle)
        lang = _detect_bundle_language(bundle)

        harness_path = None
        for name in _HARNESS_FILES:
            candidate = bundle / name
            if candidate.is_file():
                harness_path = candidate
                break

        if harness_path is not None:
            hygiene_text = harness_path.read_text(
                encoding="utf-8", errors="replace"
            )
            lc = check_lifecycle_hygiene(lang, hygiene_text)
            findings = lc.findings
        else:
            lc = None
            findings = []

        status = "PASS" if rep.ready_for_pr else "FAIL"
        print(
            f"[{status}] {bundle.name}: "
            f"oss_fuzz_issues={len(rep.issues)} "
            f"lifecycle_warnings={len(findings)}"
        )

        for issue in rep.issues:
            print(f"  [{issue.severity}] {issue.file} ({issue.rule}): {issue.message}")
        for finding in findings:
            print(f"  [{finding.severity}] lifecycle ({finding.rule}): {finding.message}")

        if rep.ready_for_pr:
            ready += 1

    print(f"ready_for_pr: {ready}/{total}")

    if strict and ready < total:
        raise typer.Exit(code=1)
