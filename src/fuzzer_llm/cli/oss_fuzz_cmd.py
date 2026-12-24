from __future__ import annotations

import re
import shutil
from pathlib import Path

import typer

from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
)
from fuzzer_llm.verification.build_sh_linter import lint_build_sh

__all__ = ["oss_fuzz_export_command"]

_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_HARNESS_FILENAMES = (
    "atheris_harness.py",
    "primary_harness.py",
    "fuzz_target.py",
    "fuzz_target.c",
    "fuzz_target.cc",
    "fuzz_target.cpp",
    "fuzz_target.rs",
    "fuzz_target_test.go",
    "fuzz_target.js",
    "fuzz_target.ts",
    "FuzzTarget.kt",
    "FuzzTarget.swift",
)

_HARNESS_GLOBS = (
    "*_fuzz_test.go",
    "fuzz_*.js",
    "fuzz_*.ts",
    "fuzz/fuzz_targets/*.rs",
    "fuzz_targets/*.rs",
)


def _find_harnesses(run_dir: Path) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    search_roots = [run_dir] + sorted(p for p in run_dir.iterdir() if p.is_dir())
    for root in search_roots:
        for base in (root, root / "harness"):
            if not base.is_dir():
                continue
            for name in _HARNESS_FILENAMES:
                cand = base / name
                if cand.is_file() and cand.resolve() not in seen:
                    seen.add(cand.resolve())
                    found.append(cand)
        for pat in _HARNESS_GLOBS:
            for cand in sorted(root.glob(pat)):
                if cand.is_file() and cand.resolve() not in seen:
                    seen.add(cand.resolve())
                    found.append(cand)
    return found


def _copy_unique(src: Path, dest_dir: Path, prefix: str = "") -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    if dest.exists() and prefix:
        dest = dest_dir / f"{prefix}_{src.name}"
    if dest.exists():
        stem, suffix = src.stem, src.suffix
        idx = 2
        while (dest_dir / f"{stem}_{idx}{suffix}").exists():
            idx += 1
        dest = dest_dir / f"{stem}_{idx}{suffix}"
    shutil.copy2(src, dest)
    return dest


def oss_fuzz_export_command(
    run_dir: Path = typer.Argument(..., help="Completed FuzzerLLM run directory."),  # noqa: B008
    out_dir: Path = typer.Option(..., "--out-dir", help="Destination directory for projects/<name>."),  # noqa: B008
    project_name: str = typer.Option("target", "--project", help="OSS-Fuzz project directory name."),
    language: str = typer.Option("c", "--language", help="Primary project language."),
) -> None:
    """Export a drop-in Google OSS-Fuzz PR directory from a completed run."""
    if not run_dir.is_dir():
        typer.echo(f"Error: run directory not found: {run_dir}", err=True)
        raise typer.Exit(code=1)

    if not _PROJECT_NAME_RE.match(project_name):
        typer.echo(
            f"Error: invalid project name {project_name!r}; must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$",
            err=True,
        )
        raise typer.Exit(code=1)

    projects_root = (out_dir / "projects").resolve()
    proj_dir = (projects_root / project_name).resolve()
    if not proj_dir.is_relative_to(projects_root):
        typer.echo(
            f"Error: invalid project path escapes {projects_root}: {project_name!r}",
            err=True,
        )
        raise typer.Exit(code=1)

    proj_dir.mkdir(parents=True, exist_ok=True)

    harnesses = _find_harnesses(run_dir)
    copied_harnesses = 0
    ext = {
        "python": "py",
        "c": "c",
        "cpp": "cpp",
        "rust": "rs",
        "go": "go",
        "js": "js",
        "ts": "ts",
        "kotlin": "kt",
        "swift": "swift",
    }.get(language.lower(), "c")
    primary_harness_name = f"harness.{ext}"
    for harness in harnesses:
        prefix = harness.parent.name if harness.parent != run_dir else ""
        dest = _copy_unique(harness, proj_dir, prefix=prefix)
        if copied_harnesses == 0:
            primary_harness_name = dest.name
        copied_harnesses += 1

    project_yaml = render_project_yaml(language)
    (proj_dir / "project.yaml").write_text(project_yaml, encoding="utf-8")

    dockerfile = render_dockerfile(language, project_name=project_name)
    (proj_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")

    build_sh = render_oss_fuzz_build_sh(language, primary_harness_name, project_name)
    build_path = proj_dir / "build.sh"
    build_path.write_text(build_sh, encoding="utf-8")
    build_path.chmod(0o755)

    issues = lint_build_sh(build_sh, language=language)

    checklist = (
        "# OSS-Fuzz PR Checklist\n"
        "\n"
        "- [ ] `primary_contact` set to a reachable maintainer email in `project.yaml`\n"
        "- [ ] Sanitizers enabled (address + undefined behavior)\n"
        "- [ ] Harness output written to `$OUT`\n"
        "- [ ] No hardcoded `-fsanitize=` flags in `build.sh`\n"
        "- [ ] Seed corpus present under `seeds/`\n"
        "- [ ] Dictionary present (`.dict`) if applicable\n"
        "- [ ] OSS-Fuzz Docker test command verified:\n"
        "      `docker run --rm -v $OUT:/out <image> $OUT/harness`\n"
    )
    (proj_dir / "PR_CHECKLIST.md").write_text(checklist, encoding="utf-8")

    copied_dicts = 0
    dict_sources = sorted(run_dir.glob("*.dict")) + sorted(run_dir.glob("*/*.dict"))
    for dict_file in dict_sources:
        if dict_file.is_file():
            prefix = dict_file.parent.name if dict_file.parent != run_dir else ""
            _copy_unique(dict_file, proj_dir, prefix=prefix)
            copied_dicts += 1

    seeds_dir = proj_dir / "seeds"
    copied_seeds = 0
    seed_sources = sorted(run_dir.glob("seeds/*")) + sorted(run_dir.glob("*/seeds/*"))
    for seed in seed_sources:
        if copied_seeds >= 64:
            break
        if seed.is_file():
            prefix = seed.parent.parent.name if seed.parent.parent != run_dir else ""
            _copy_unique(seed, seeds_dir, prefix=prefix)
            copied_seeds += 1

    print(f"Exported OSS-Fuzz project '{project_name}' to {proj_dir}")
    print("  - project.yaml")
    print("  - Dockerfile")
    print("  - build.sh (0o755)")
    print("  - PR_CHECKLIST.md")
    print(f"  - copied {copied_harnesses} harness file(s) into {proj_dir}")
    print(f"  - copied {copied_dicts} dict file(s) into {proj_dir}")
    print(f"  - copied {copied_seeds} seed file(s) into {seeds_dir}")
    for issue in issues:
        print(f"  - build.sh lint [{issue.severity}] {issue.code}: {issue.message}")
