"""Tests for M244 Git-Diff Directed PR Fuzzer (src/fuzzer_llm/ingestion/pr_diff_fuzzer.py).

Covers unified-diff parsing, path-traversal rejection, spatial-hazard/oracle
prioritization, and real-git-repo diff collection.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.ingestion.pr_diff_fuzzer import (
    DiffHunkRange,
    PrFuzzPlan,
    collect_git_diff,
    parse_unified_diff,
    plan_pr_fuzzing,
    plan_pr_fuzzing_from_git,
)


def _write(path: Path, contents: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)
    return path


def test_parse_unified_diff_and_block_traversal(tmp_path: Path) -> None:
    """Parse a multi-hunk unified diff and reject path-traversal attempts."""
    _write(tmp_path / "parser.c", "int main(void) { return 0; }\n")
    _write(tmp_path / "codec.py", "def encode_pkt(p):\n    return p\n")

    diff_text = (
        "diff --git a/src/parser.c b/src/parser.c\n"
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -1,2 +1,3 @@\n"
        " int main(void) {\n"
        "+    char buf[64];\n"
        "     return 0;\n"
        " }\n"
        "diff --git a/src/codec.py b/src/codec.py\n"
        "--- a/src/codec.py\n"
        "+++ b/src/codec.py\n"
        "@@ -1,2 +1,4 @@\n"
        " def encode_pkt(p):\n"
        "+    out = bytearray()\n"
        "+    out += p\n"
        "     return p\n"
    )

    ranges = parse_unified_diff(diff_text)
    assert isinstance(ranges, list)
    assert all(isinstance(r, DiffHunkRange) for r in ranges)

    by_path = {r.file_path: r for r in ranges}
    assert set(by_path) == {"src/parser.c", "src/codec.py"}

    parser_range = by_path["src/parser.c"]
    assert parser_range.start_line == 1
    assert parser_range.line_count == 1
    assert len(parser_range.added_lines) == 1
    assert parser_range.added_lines[0] == (2, "    char buf[64];")

    codec_range = by_path["src/codec.py"]
    assert codec_range.start_line == 1
    assert codec_range.line_count == 2
    assert codec_range.added_lines == [(2, "    out = bytearray()"), (3, "    out += p")]

    assert parser_range.to_dict() == {
        "file_path": "src/parser.c",
        "start_line": 1,
        "line_count": 1,
        "added_lines": [(2, "    char buf[64];")],
    }

    # Path-traversal attempts must be safely rejected/ignored.
    traversal_diffs = [
        "diff --git a/src/parser.c b/src/parser.c\n"
        "--- a/src/parser.c\n"
        "+++ b/../../etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-x\n"
        "+y\n",
        "diff --git a/src/parser.c b/src/parser.c\n"
        "--- a/src/parser.c\n"
        "+++ b//etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-x\n"
        "+y\n",
    ]
    for traversal_diff in traversal_diffs:
        with pytest.raises(ValueError):
            parse_unified_diff(traversal_diff)


def test_plan_pr_fuzzing_prioritizes_spatial_hazards_and_oracles(tmp_path: Path) -> None:
    """Spatial hazards (memcpy) outrank oracle candidates (encode/decode)."""
    _write(
        tmp_path / "parser.c",
        "\n".join(f"line{i}\n" for i in range(1, 6)) + "memcpy(buf, data, size);\n",
    )
    _write(
        tmp_path / "codec.py",
        "def encode_pkt(p):\n    return p\n\n\ndef decode_pkt(p):\n    return p\n",
    )

    diff_text = (
        "diff --git a/parser.c b/parser.c\n"
        "--- a/parser.c\n"
        "+++ b/parser.c\n"
        "@@ -1,6 +1,6 @@\n"
        " line1\n"
        " line2\n"
        " line3\n"
        " line4\n"
        " line5\n"
        "-memcpy(buf, data, size);\n"
        "+memcpy(buf, data, size + 1);\n"
        "diff --git a/codec.py b/codec.py\n"
        "--- a/codec.py\n"
        "+++ b/codec.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def encode_pkt(p):\n"
        "-    return p\n"
        "+    # safe: validated upstream\n"
        "+    return p\n"
    )

    plan = plan_pr_fuzzing(tmp_path, diff_text)
    assert isinstance(plan, PrFuzzPlan)
    assert plan.changed_files_count == 2

    by_path = {t.file_path: t for t in plan.targets}
    assert set(by_path) == {"parser.c", "codec.py"}

    parser_target = by_path["parser.c"]
    codec_target = by_path["codec.py"]
    assert 6 in parser_target.changed_lines
    assert parser_target.risk_score > codec_target.risk_score
    assert len(parser_target.hazards) >= 1
    assert len(codec_target.oracle_candidates) >= 1

    assert isinstance(json.dumps(plan.to_dict()), str)

    markdown = plan.to_markdown()
    assert "| File | Risk |" in markdown and "parser.c" in markdown and "codec.py" in markdown
    header, *_ = markdown.strip().splitlines()
    assert "Directed Fuzzing Plan" in header


def test_plan_pr_fuzzing_from_real_git_repo(tmp_path: Path) -> None:
    """Collect a real git diff and target the unsafe strcpy addition."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(repo / "pkt.c", "void f(const char *input) {\n    char buf[64];\n}\n")

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    _git("init", "-q")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test")
    _git("add", "pkt.c")
    _git("commit", "-q", "-m", "v1")

    _write(repo / "pkt.c", "void f(const char *input) {\n    char buf[64];\n    strcpy(buf, input);\n}\n")
    _git("add", "pkt.c")
    _git("commit", "-q", "-m", "v2")

    diff_text = collect_git_diff(repo, base_ref="HEAD~1", head_ref="HEAD")
    assert "strcpy" in diff_text

    plan = plan_pr_fuzzing_from_git(repo, base_ref="HEAD~1", head_ref="HEAD")
    assert isinstance(plan, PrFuzzPlan)
    assert len(plan.targets) == 1

    target = plan.targets[0]
    assert target.file_path == "pkt.c"
    assert len(target.hazards) >= 1
