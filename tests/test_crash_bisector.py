"""Tests for fuzzer_llm.verification.crash_bisector."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.verification.crash_bisector import (
    plan_git_bisect,
    run_git_bisect_in_bwrap,
)


def _have(*cmds: str) -> bool:
    return all(shutil.which(c) is not None for c in cmds)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(repo: Path, rel: str, content: str, subject: str) -> str:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    _git(repo, "add", rel)
    _git(repo, "commit", "--allow-empty", "-m", subject)
    return _git(repo, "rev-parse", "HEAD")


def test_refuses_without_danger_flag_and_rejects_option_injection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    c0 = _commit(repo, "parser.c", "int LLVMFuzzerTestOneInput(const unsigned char *D, unsigned int S){return 0;}\n", "init")
    c1 = _commit(repo, "parser.c", "int LLVMFuzzerTestOneInput(const unsigned char *D, unsigned int S){return 0;}\n/* safe helper comment */\n", "add helper")
    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"BUG!")

    # 1) no danger flag -> PermissionError
    with pytest.raises(PermissionError):
        run_git_bisect_in_bwrap(
            repo, c0, c1,
            source_file_rel="parser.c",
            pov_bytes=b"BUG!",
            work_dir=tmp_path / "wt",
            dangerously_execute_created_code=False,
        )

    # 2) option injection into good_ref -> ValueError
    with pytest.raises(ValueError):
        plan_git_bisect(
            repo, "--exec=evil", c1,
            build_cmd="clang -fsanitize=address -o bin parser.c",
            run_binary_rel="bin",
            pov_path=pov,
        )


@pytest.mark.skipif(not _have("git", "clang", "bwrap"), reason="git/clang/bwrap missing")
def test_live_git_bisect_pinpoints_exact_bug_introducing_commit_in_bwrap(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")

    safe = (
        "int LLVMFuzzerTestOneInput(const unsigned char *Data, unsigned int Size) {\n"
        "  if (Size > 2) return 0;\n"
        "  volatile char s = 0;\n"
        "  char b[2];\n"
        "  __builtin_memcpy(b, Data, Size);\n"
        "  s = b[0];\n"
        "  (void)s;\n"
        "  return 0;\n"
        "}\n"
    )
    buggy = (
        "int LLVMFuzzerTestOneInput(const unsigned char *Data, unsigned int Size) {\n"
        "  volatile char s = 0;\n"
        "  char b[2];\n"
        "  __builtin_memcpy(b, Data, Size);\n"
        "  s = b[0];\n"
        "  (void)s;\n"
        "  return 0;\n"
        "}\n"
    )
    buggy_comment = buggy + "// still buggy\n"
    buggy_refactor = (
        "int LLVMFuzzerTestOneInput(const unsigned char *Data, unsigned int Size) {\n"
        "  volatile char v = 0;\n"
        "  char buf[2];\n"
        "  __builtin_memcpy(buf, Data, Size);\n"
        "  v = buf[0];\n"
        "  (void)v;\n"
        "  return 0;\n"
        "}\n"
    )

    c0 = _commit(repo, "parser.c", safe, "init safe parser")
    _commit(repo, "parser.c", safe + "\n/* safe helper comment */\n", "add helper")
    c2 = _commit(repo, "parser.c", buggy, "INTRODUCE BUG: unchecked memcpy")
    _commit(repo, "parser.c", buggy_comment, "add comment")
    c4 = _commit(repo, "parser.c", buggy_refactor, "refactor var")

    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"BUG!")

    plan = plan_git_bisect(
        repo, c0, c4,
        build_cmd="clang -fsanitize=address -o bin parser.c",
        run_binary_rel="bin",
        pov_path=pov,
    )
    assert plan.total_commits_in_range == 4
    assert "bwrap" in plan.bisect_script

    report = run_git_bisect_in_bwrap(
        repo, c0, c4,
        source_file_rel="parser.c",
        pov_bytes=b"BUG!",
        work_dir=tmp_path / "wt_work",
        dangerously_execute_created_code=True,
    )

    assert report.culprit_commit == c2
    assert "INTRODUCE BUG" in report.culprit_subject
    assert len(report.steps) <= 4
    d = report.to_dict()
    json.dumps(d)
    md = report.to_markdown()
    assert c2[:8] in md
