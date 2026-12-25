"""
Generates hardened GitHub Actions workflows for continuous PR fuzzing using FuzzerLLM.
"""

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class CiFuzzConfig:
    """Configuration for the generated CiFuzz GitHub Action workflow."""

    workflow_name: str = "FuzzerLLM Continuous PR Fuzzing"
    default_branch: str = "main"
    fuzz_duration_secs: int = 300
    workers: int = 2
    languages: list[str] = field(default_factory=lambda: ["python", "c"])
    upload_sarif: bool = True
    post_pr_comment: bool = True
    cache_corpus: bool = True
    cron_schedule: str = "0 3 * * *"


def render_cifuzz_workflow(config: CiFuzzConfig | None = None) -> str:
    """Renders a production-grade GitHub Actions YAML string."""
    cfg = config or CiFuzzConfig()

    # Define triggers
    on_config = {
        "pull_request": {"branches": [cfg.default_branch]},
        "workflow_dispatch": {},
        "schedule": {"cron": cfg.cron_schedule},
    }

    # Permissions: Least privilege for security scanning and PR comments
    permissions = {
        "contents": "read",
        "security-events": "write",
        "pull-requests": "write",
    }

    steps = [
        {
            "name": "Checkout code",
            "uses": "actions/checkout@v4",
            "with": {"fetch-depth": 0},
        },
        {
            "name": "Install dependencies",
            "run": "sudo apt-get update && sudo apt-get install -y bubblewrap build-essential",
        },
    ]

    # Language toolchain setup
    if "python" in cfg.languages:
        steps.append(
            {"name": "Setup Python", "uses": "actions/setup-python@v5", "with": {"python-version": "3.10"}}
        )
    if "c" in cfg.languages:
        steps.append({"name": "Setup C Toolchain", "run": "sudo apt-get install -y clang lld"})

    # Cache management
    if cfg.cache_corpus:
        cache_key = "fuzz-corpus-${{ runner.os }}-${{ github.ref_name }}"
        steps.append(
            {
                "name": "Restore Fuzzing Corpus",
                "uses": "actions/cache@v4",
                "with": {
                    "path": "fuzz_corpus",
                    "key": cache_key,
                    "restore-keys": "fuzz-corpus-${{ runner.os }}-",
                },
            }
        )

    # FuzzerLLM PR-Fuzzing logic
    # We use github.base_ref for PRs, fallback to default_branch for schedule/dispatch
    # The base ref expression is passed through a step env map to avoid
    # GitHub Actions expression injection inside the run shell command.
    pr_fuzz_cmd = "fuzzerllm pr-fuzz . --base origin/${BASE_REF} --head HEAD --out pr_fuzz_out"

    steps.append(
        {
            "name": "Run FuzzerLLM PR-Fuzz",
            "run": pr_fuzz_cmd,
            "env": {
                "FUZZER_LLM_API_KEY": "${{ secrets.FUZZER_LLM_API_KEY }}",
                "BASE_REF": "${{ github.base_ref || github.ref_name }}",
            },
        }
    )

    # Arena Fuzzing
    arena_cmd = (
        f"fuzzerllm arena . --dangerously-execute-created-code --autostart "
        f"--duration {cfg.fuzz_duration_secs} --workers {cfg.workers} --db arena_results/arena.sqlite3"
    )
    steps.append(
        {
            "name": "Run FuzzerLLM Arena",
            "run": arena_cmd,
            "env": {"FUZZER_LLM_API_KEY": "${{ secrets.FUZZER_LLM_API_KEY }}"},
        }
    )

    # SARIF Upload
    if cfg.upload_sarif:
        steps.append(
            {
                "name": "Upload SARIF results",
                "uses": "github/codeql-action/upload-sarif@v3",
                "if": "always()",
                "with": {"sarif_file": "arena_results/results.sarif"},
            }
        )

    # Artifact Upload
    steps.append(
        {
            "name": "Upload Crash Artifacts",
            "uses": "actions/upload-artifact@v4",
            "if": "always()",
            "with": {
                "name": "fuzz-crashes",
                "path": "arena_results/crashes/",
                "retention-days": 14,
            },
        }
    )

    # PR Commenting
    if cfg.post_pr_comment:
        steps.append(
            {
                "name": "Post PR Comment",
                "run": "echo 'Fuzzing complete. Check SARIF results for details.' >> $GITHUB_STEP_SUMMARY",
                "if": "github.event_name == 'pull_request'",
            }
        )

    workflow = {
        "name": cfg.workflow_name,
        "on": on_config,
        "permissions": permissions,
        "jobs": {"fuzzing": {"runs-on": "ubuntu-latest", "steps": steps}},
    }

    return yaml.dump(workflow, sort_keys=False)


def write_cifuzz_workflow(
    repo_root: Path,
    config: CiFuzzConfig | None = None,
    filename: str = "fuzzerllm-cifuzz.yml",
) -> Path:
    """Writes the workflow file to the .github/workflows directory."""
    # 1. Reject empty filename
    if not filename:
        raise ValueError(f"Path traversal or unsafe workflow filename rejected: {filename!r}")

    # 2. Reject forbidden characters/patterns
    forbidden = ["..", "/", "\\", "\x00"]
    if any(p in filename for p in forbidden):
        raise ValueError(f"Path traversal or unsafe workflow filename rejected: {filename!r}")

    target_dir = (repo_root / ".github" / "workflows").resolve()
    target_path = (target_dir / filename).resolve()

    # 3. Verify resolved destination is inside the target directory
    if not target_path.is_relative_to(target_dir):
        raise ValueError(f"Path traversal or unsafe workflow filename rejected: {filename!r}")

    target_dir.mkdir(parents=True, exist_ok=True)

    content = render_cifuzz_workflow(config)
    target_path.write_text(content, encoding="utf-8")

    return target_path
