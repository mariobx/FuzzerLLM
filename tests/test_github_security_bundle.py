import json
from pathlib import Path

import yaml

from fuzzer_llm.export.github_security_bundle import (
    SecurityBundleResult,
    generate_github_security_bundle,
)


def _write_http_parser_c(path: Path) -> None:
    path.write_text(
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "\n"
        "void parse_http(const char *buf, size_t len) {\n"
        "    assert(buf != NULL);\n"
        "    char dst[256];\n"
        "    memcpy(dst, buf, len);\n"
        "    printf(\"%s\\n\", dst);\n"
        "}\n"
    )


def _write_utils_c(path: Path) -> None:
    path.write_text(
        "#include <string.h>\n"
        "\n"
        "size_t safe_len(const char *s) {\n"
        "    return strlen(s);\n"
        "}\n"
    )


def _has_top_level_security_events_write(workflow: object) -> bool:
    if not isinstance(workflow, dict):
        return False
    permissions = workflow.get("permissions")
    if not isinstance(permissions, dict):
        return False
    return permissions.get("security-events") == "write"


def _every_job_runs_on(workflow: object) -> bool:
    if not isinstance(workflow, dict):
        return False
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return False
    if not jobs:
        return False
    for job in jobs.values():
        if not isinstance(job, dict):
            return False
        if "runs-on" not in job:
            return False
    return True


def test_generate_github_security_bundle_end_to_end(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _write_http_parser_c(repo_dir / "http_parser.c")
    _write_utils_c(repo_dir / "utils.c")

    out_dir = tmp_path / "bundle"
    res = generate_github_security_bundle(
        repo_dir, out_dir, project_name="minihttp"
    )

    assert isinstance(res, SecurityBundleResult)
    assert res.primary_language == "c"
    assert len(res.files_written) == 4

    workflow_path = out_dir / ".github" / "workflows" / "fuzzerllm-continuous.yml"
    makefile_path = out_dir / "Makefile.fuzz"
    playbook_path = out_dir / "FUZZING_PLAYBOOK.md"
    manifest_path = out_dir / "bundle_manifest.json"

    assert workflow_path.exists()
    assert makefile_path.exists()
    assert playbook_path.exists()
    assert manifest_path.exists()

    with workflow_path.open("r", encoding="utf-8") as fh:
        workflow = yaml.safe_load(fh)
    assert isinstance(workflow, dict)
    assert "jobs" in workflow
    assert _has_top_level_security_events_write(workflow)
    assert _every_job_runs_on(workflow)

    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = json.loads(fh.read())
    assert isinstance(manifest, dict)
    assert "minihttp" in json.dumps(manifest)

    assert isinstance(json.dumps(res.to_dict()), str)
    assert "minihttp" in res.to_markdown()


def test_empty_repo_generates_clean_bundle(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    out_dir = tmp_path / "bundle"
    res = generate_github_security_bundle(repo_dir, out_dir, project_name="empty")

    assert isinstance(res, SecurityBundleResult)
    assert len(res.files_written) == 4

    assert (
        out_dir / ".github" / "workflows" / "fuzzerllm-continuous.yml"
    ).exists()
    assert (out_dir / "Makefile.fuzz").exists()
    assert (out_dir / "FUZZING_PLAYBOOK.md").exists()
    assert (out_dir / "bundle_manifest.json").exists()

    assert isinstance(json.dumps(res.to_dict()), str)
    assert res.to_markdown()
