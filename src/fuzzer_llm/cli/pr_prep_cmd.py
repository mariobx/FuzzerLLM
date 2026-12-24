from __future__ import annotations

import sys
from pathlib import Path

import typer

from fuzzer_llm.cli.verify_cmd import _detect_bundle_language, _find_bundle_dirs
from fuzzer_llm.verification.harness_audit import audit_bundle
from fuzzer_llm.verification.oss_fuzz_contact import apply_contact_to_run


def _print_error(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr)


def audit_bundle_command(
    run_dir: Path,
    strict: bool = False,
) -> None:
    """Audit all bundles in a run directory."""
    if not run_dir.is_dir():
        _print_error(f"Run directory does not exist: {run_dir}")
        raise typer.Exit(code=2)

    total = 0
    clean = 0

    for b in _find_bundle_dirs(run_dir):
        total += 1
        rep = audit_bundle(b, language=_detect_bundle_language(b))
        is_clean = (
            rep.fake_def_clean
            and rep.lifecycle_clean
            and rep.oss_fuzz_ready
            and rep.seed_count > 0
        )
        status = "OK" if is_clean else "ISSUE"
        print(
            f"[{status}] {b.name} lang={rep.language} "
            f"fake_def={rep.fake_def_clean} lifecycle={rep.lifecycle_clean} "
            f"oss_fuzz={rep.oss_fuzz_ready} seeds={rep.seed_count} "
            f"entropy={rep.avg_seed_entropy:.2f}"
        )
        if is_clean:
            clean += 1
        else:
            for issue in rep.issues:
                print(f"  {issue}")

    print(f"clean_bundles: {clean}/{total}")

    if strict and clean < total:
        raise typer.Exit(code=1)


def set_oss_fuzz_contact_command(
    run_dir: Path,
    primary_contact: str,
    auto_cc: list[str] | None = None,
) -> None:
    """Set OSS-Fuzz contact information in a run directory."""
    if not run_dir.is_dir():
        _print_error(f"Run directory does not exist: {run_dir}")
        raise typer.Exit(code=2)

    try:
        updated = apply_contact_to_run(
            run_dir,
            primary_contact=primary_contact,
            auto_ccs=auto_cc,
        )
    except ValueError as exc:
        _print_error(str(exc))
        raise typer.Exit(code=2) from exc

    print(f"updated_project_yaml: {updated}")
