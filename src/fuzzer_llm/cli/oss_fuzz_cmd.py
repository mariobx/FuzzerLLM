from __future__ import annotations

import shutil
from pathlib import Path

import typer

from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
)

__all__ = ["oss_fuzz_export_command"]


def oss_fuzz_export_command(
    run_dir: Path = typer.Argument(..., help="Completed FuzzerLLM run directory."),  # noqa: B008
    out_dir: Path = typer.Option(..., "--out-dir", help="Destination directory for projects/<name>."),  # noqa: B008
    project_name: str = typer.Option("target", "--project", help="OSS-Fuzz project directory name."),
    language: str = typer.Option("c", "--language", help="Primary project language."),
) -> None:
    """Export a drop-in Google OSS-Fuzz PR directory from a completed run."""
    if not run_dir.is_dir():
        print(f"Error: run directory not found: {run_dir}")
        raise typer.Exit(code=1)

    proj_dir = out_dir / "projects" / project_name
    proj_dir.mkdir(parents=True, exist_ok=True)

    project_yaml = render_project_yaml(language)
    (proj_dir / "project.yaml").write_text(project_yaml)

    dockerfile = render_dockerfile(language, project_name=project_name)
    (proj_dir / "Dockerfile").write_text(dockerfile)

    ext = {"python": "py", "c": "c", "cpp": "cpp", "rust": "rs", "go": "go", "js": "js", "ts": "ts", "kotlin": "kt", "swift": "swift"}.get(language.lower(), "c")
    build_sh = render_oss_fuzz_build_sh(language, f"harness.{ext}", project_name)
    build_path = proj_dir / "build.sh"
    build_path.write_text(build_sh)
    build_path.chmod(0o755)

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
    (proj_dir / "PR_CHECKLIST.md").write_text(checklist)

    copied = 0
    for dict_file in run_dir.glob("*.dict"):
        shutil.copy2(dict_file, proj_dir / dict_file.name)
        copied += 1

    seeds_dir = proj_dir / "seeds"
    seed_files = sorted(run_dir.glob("seeds/*"))[:64]
    for seed in seed_files:
        if seed.is_file():
            seeds_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(seed, seeds_dir / seed.name)
            copied += 1

    print(f"Exported OSS-Fuzz project '{project_name}' to {proj_dir}")
    print("  - project.yaml")
    print("  - Dockerfile")
    print("  - build.sh (0o755)")
    print("  - PR_CHECKLIST.md")
    print(f"  - copied {copied} seed/dict file(s) into seeds/")
