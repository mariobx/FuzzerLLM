"""Static CI template renderers for ClusterFuzzLite and GitLab CI.

This module produces pure string templates for CI integration. It performs no
execution, no network access, and is machine-agnostic.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._/+:-]+$")

_GITHUB_WORKFLOW = """\
name: ClusterFuzzLite

on:
  pull_request:
  schedule:
    - cron: '0 0 * * 0'

permissions:
  contents: read

jobs:
  clusterfuzzlite:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        sanitizer:
{sanitizers}
    steps:
      - name: Build Fuzzers
        id: build
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: {language}
          sanitizer: ${{{{ matrix.sanitizer }}}}
          fuzz-seconds: {fuzz_seconds}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {language}
          sanitizer: ${{{{ matrix.sanitizer }}}}
          fuzz-seconds: {fuzz_seconds}
"""

_GITLAB_CI = """\
fuzz:
  stage: fuzz
  # Replace with a pinned image digest in production CI.
  image: {image}
  script:
    - echo {echo_msg}
  artifacts:
    when: always
    paths:
      - crashes/
      - reports/
"""

_GITLAB_IMAGE = "registry.gitlab.com/gitlab-org/security-products/analyzers/clusterfuzzlite:latest"


def _validate_single_line(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or "\n" in cleaned or "\r" in cleaned:
        raise ValueError(f"Invalid {label}: must be a non-empty single-line string")
    return cleaned


def _yaml_quote(value: str) -> str:
    if _SAFE_VALUE_RE.match(value):
        return value
    return json.dumps(value)


def _map_language(language: str) -> str:
    normalized = _validate_single_line(language, "language").lower()
    if normalized in ("c", "cpp"):
        return "c++"
    if normalized in ("js", "ts"):
        return "javascript"
    if normalized in ("python", "rust", "go"):
        return normalized
    if normalized == "kotlin":
        return "jvm"
    if normalized == "swift":
        return "swift"
    return normalized


def _sanitizers(language: str) -> list[str]:
    m = _map_language(language)
    if m in ("go", "jvm"):
        return ["address"]
    return ["address", "undefined"]


def render_github_clusterfuzzlite_yml(language: str, *, fuzz_seconds: int = 300) -> str:
    mapped_lang = _yaml_quote(_map_language(language))
    sanitizers = "\n".join(f"          - {s}" for s in _sanitizers(language))
    return _GITHUB_WORKFLOW.format(
        language=mapped_lang,
        fuzz_seconds=int(fuzz_seconds),
        sanitizers=sanitizers,
    )


def render_gitlab_ci_fuzz_yml(language: str, target_rel_path: str) -> str:
    _ = _map_language(language)
    safe_target = _validate_single_line(target_rel_path, "target_rel_path")
    echo_msg = json.dumps(f"Running fuzzer against {safe_target}")
    return _GITLAB_CI.format(
        image=_GITLAB_IMAGE,
        echo_msg=echo_msg,
    )


def render_cflite_pr_yml(language: str, *, fuzz_seconds: int = 300) -> str:
    lang = _yaml_quote(_map_language(language))
    secs = int(fuzz_seconds)
    return f"""name: ClusterFuzzLite PR
on:
  pull_request:
jobs:
  clusterfuzzlite:
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: {lang}
          mode: code-change
          fuzz-seconds: {secs}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {lang}
          mode: code-change
          fuzz-seconds: {secs}
"""


def render_cflite_batch_yml(language: str, *, fuzz_seconds: int = 1800) -> str:
    lang = _yaml_quote(_map_language(language))
    secs = int(fuzz_seconds)
    return f"""name: ClusterFuzzLite Batch
on:
  schedule:
    - cron: '0 0 * * 0'
jobs:
  clusterfuzzlite:
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: {lang}
          mode: batch
          fuzz-seconds: {secs}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {lang}
          mode: batch
          fuzz-seconds: {secs}
"""


def render_cflite_coverage_yml(language: str) -> str:
    lang = _yaml_quote(_map_language(language))
    return f"""name: ClusterFuzzLite Coverage
on:
  schedule:
    - cron: '0 0 * * 0'
jobs:
  clusterfuzzlite:
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: {lang}
          mode: coverage
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {lang}
          mode: coverage
"""


def write_ci_pack(
    out_dir: Path,
    language: str,
    target_rel_path: str,
    *,
    fuzz_seconds: int = 300,
) -> list[Path]:
    github_dir = out_dir / ".github" / "workflows"
    github_dir.mkdir(parents=True, exist_ok=True)
    github_path = github_dir / "clusterfuzzlite.yml"
    github_path.write_text(render_github_clusterfuzzlite_yml(language, fuzz_seconds=fuzz_seconds))

    gitlab_path = out_dir / ".gitlab-ci-fuzz.yml"
    gitlab_path.write_text(render_gitlab_ci_fuzz_yml(language, target_rel_path))

    return [github_path, gitlab_path]
