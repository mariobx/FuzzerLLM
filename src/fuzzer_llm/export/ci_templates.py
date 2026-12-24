"""Static CI template renderers for ClusterFuzzLite and GitLab CI.

This module produces pure string templates for CI integration. It performs no
execution, no network access, and is machine-agnostic.
"""
from __future__ import annotations

from pathlib import Path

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
          sanitizer: {sanitizer}
          fuzz_seconds: {fuzz_seconds}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {language}
          sanitizer: {sanitizer}
          fuzz_seconds: {fuzz_seconds}
"""

_GITLAB_CI = """\
fuzz:
  stage: fuzz
  image: {image}
  script:
    - echo "Running fuzzer against {target_rel_path}"
  artifacts:
    when: always
    paths:
      - crashes/
      - reports/
"""

_GITLAB_IMAGE = "gcr.io/clusterfuzzlite/build-fuzzers@sha256:0000000000000000000000000000000000000000000000000000000000000000"


def _map_language(language: str) -> str:
    normalized = language.strip().lower()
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
    if language == "go" and m == "jvm":
        return ["address"]
    return ["address", "undefined"]


def render_github_clusterfuzzlite_yml(language: str, *, fuzz_seconds: int = 300) -> str:
    sanitizers = "          - " + "\n          - ".join(_sanitizers(language))
    return _GITHUB_WORKFLOW.format(
        language=_map_language(language),
        sanitizer=",".join(_sanitizers(language)),
        fuzz_seconds=fuzz_seconds,
        sanitizers=sanitizers,
    )


def render_gitlab_ci_fuzz_yml(language: str, target_rel_path: str) -> str:
    return _GITLAB_CI.format(
        image=_GITLAB_IMAGE,
        target_rel_path=target_rel_path,
    )


def render_cflite_pr_yml(language: str, *, fuzz_seconds: int = 300) -> str:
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
          language: {_map_language(language)}
          mode: code-change
          fuzz_seconds: {fuzz_seconds}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {_map_language(language)}
          mode: code-change
          fuzz_seconds: {fuzz_seconds}
"""


def render_cflite_batch_yml(language: str, *, fuzz_seconds: int = 1800) -> str:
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
          language: {_map_language(language)}
          mode: batch
          fuzz_seconds: {fuzz_seconds}
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {_map_language(language)}
          mode: batch
          fuzz_seconds: {fuzz_seconds}
"""


def render_cflite_coverage_yml(language: str) -> str:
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
          language: {_map_language(language)}
          mode: coverage
      - name: Run Fuzzers
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          language: {_map_language(language)}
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
