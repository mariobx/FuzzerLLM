"""M302 Git-Commit Regression Bisector.

Pure-stdlib module that plans and executes a binary-search git bisect to
pinpoint the exact commit that introduced a fuzzer crash.  The live path
runs every candidate build+run inside a zero-network ``bwrap`` sandbox and
never mutates the user's working tree (isolated ``git worktree``).
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
)

__all__ = [
    "BisectStep",
    "BisectReport",
    "plan_git_bisect",
    "run_git_bisect_in_bwrap",
]


@dataclass
class BisectStep:
    """One bisect probe against a single commit."""

    step: int
    commit_sha: str
    status: Literal["good", "bad", "skip", "error"]
    exit_code: int
    elapsed_secs: float
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "commit_sha": self.commit_sha,
            "status": self.status,
            "exit_code": self.exit_code,
            "elapsed_secs": self.elapsed_secs,
            "note": self.note,
        }


@dataclass
class BisectReport:
    """Aggregate result of a bisect plan or live bwrap bisection."""

    repo_dir: str
    good_ref: str
    bad_ref: str
    total_commits_in_range: int
    culprit_commit: str | None
    culprit_subject: str
    steps: list[BisectStep] = field(default_factory=list)
    mode: Literal["plan", "live_bwrap"] = "plan"
    bisect_script: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_dir": self.repo_dir,
            "good_ref": self.good_ref,
            "bad_ref": self.bad_ref,
            "total_commits_in_range": self.total_commits_in_range,
            "culprit_commit": self.culprit_commit,
            "culprit_subject": self.culprit_subject,
            "steps": [s.to_dict() for s in self.steps],
            "mode": self.mode,
            "bisect_script": self.bisect_script,
        }

    def to_markdown(self) -> str:
        lines = [
            "# Git Bisect Report",
            "",
            f"- **Repo:** `{self.repo_dir}`",
            f"- **Good ref:** `{self.good_ref}`",
            f"- **Bad ref:** `{self.bad_ref}`",
            f"- **Commits in range:** {self.total_commits_in_range}",
            f"- **Mode:** {self.mode}",
            f"- **Culprit commit:** `{self.culprit_commit or 'unknown'}`",
            f"- **Culprit subject:** {self.culprit_subject or 'n/a'}",
            "",
            "## Steps",
            "",
            "| Step | Commit | Status | Exit | Elapsed (s) | Note |",
            "|------|--------|--------|------|-------------|------|",
        ]
        for s in self.steps:
            lines.append(
                f"| {s.step} | `{s.commit_sha}` | {s.status} | {s.exit_code} | {s.elapsed_secs:.3f} | {s.note} |"
            )
        if self.bisect_script:
            lines += ["", "## Bisect Script", "", "```sh", self.bisect_script, "```"]
        return "\n".join(lines) + "\n"


def _validate_ref(ref: str) -> None:
    """Reject refs that could inject git options or shell metacharacters."""
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid ref (leading dash or empty): {ref!r}")
    if any(c.isspace() for c in ref):
        raise ValueError(f"Invalid ref (whitespace): {ref!r}")
    if any(c in ref for c in ";&|<>$`\\"):
        raise ValueError(f"Invalid ref (metacharacters): {ref!r}")


def _git(repo_dir: Path, *args: str) -> str:
    """Run a git command in *repo_dir* and return stripped stdout."""
    result = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _get_commits(repo_dir: Path, good_ref: str, bad_ref: str) -> list[str]:
    """Return commit SHAs in ``good_ref..bad_ref`` (oldest first)."""
    _validate_ref(good_ref)
    _validate_ref(bad_ref)
    out = _git(repo_dir, "rev-list", "--reverse", f"{good_ref}..{bad_ref}")
    return [line for line in out.splitlines() if line.strip()]


def _get_subject(repo_dir: Path, sha: str) -> str:
    try:
        return _git(repo_dir, "log", "-1", "--format=%s", sha)
    except subprocess.CalledProcessError:
        return ""


def _build_bwrap_script(
    build_cmd: str,
    run_binary_rel: str,
    pov_path: Path,
) -> str:
    """Synthesize a zero-network bwrap bisect-check shell script."""
    pov_q = shlex.quote(str(pov_path))
    run_q = shlex.quote(run_binary_rel)
    build_q = shlex.quote(build_cmd)
    return (
        "#!/bin/sh\n"
        "# Zero-network bwrap bisect check: exit 0=good, 1=bad, 125=build-fail/skip\n"
        "set -u\n"
        f"bwrap --unshare-all --unshare-net --die-with-parent --cap-drop ALL \\\n"
        f"  --clearenv --ro-bind /usr /usr --ro-bind-try /lib /lib \\\n"
        f"  --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \\\n"
        f"  --bind /work /work --proc /proc --dev /dev \\\n"
        f"  --chdir /work sh -c {shlex.quote(build_q)} || exit 125\n"
        f"bwrap --unshare-all --unshare-net --die-with-parent --cap-drop ALL \\\n"
        f"  --clearenv --ro-bind /usr /usr --ro-bind-try /lib /lib \\\n"
        f"  --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \\\n"
        f"  --bind /work /work --proc /proc --dev /dev \\\n"
        f"  --setenv ASAN_OPTIONS detect_leaks=0:abort_on_error=1 \\\n"
        f"  /work/{run_q} {pov_q}\n"
    )


def plan_git_bisect(
    repo_dir: Path,
    good_ref: str,
    bad_ref: str,
    *,
    build_cmd: str,
    run_binary_rel: str,
    pov_path: Path,
) -> BisectReport:
    """Generate a deterministic bisect plan + bwrap script. Zero execution."""
    commits = _get_commits(repo_dir, good_ref, bad_ref)
    script = _build_bwrap_script(build_cmd, run_binary_rel, pov_path)
    return BisectReport(
        repo_dir=str(repo_dir),
        good_ref=good_ref,
        bad_ref=bad_ref,
        total_commits_in_range=len(commits),
        culprit_commit=None,
        culprit_subject="",
        steps=[],
        mode="plan",
        bisect_script=script,
    )


def _run_bwrap_probe(
    worktree: Path,
    build_dir: Path,
    source_file_rel: str,
    pov_bytes: bytes,
) -> tuple[int, str]:
    """Compile & run the PoV inside bwrap at the current worktree checkout.

    Returns ``(exit_code, note)``.
    """
    # Synthesize a C regression driver from the PoV bytes.
    spec = CrashRegressionSpec(
        crash_id="bisect-probe",
        error_kind="asan",
        target_func="main",
        language="c",
        pov_bytes=pov_bytes,
        module_or_header=source_file_rel,
    )
    artifact = synthesize_regression_test(spec)
    driver_path = build_dir / artifact.filename
    driver_path.write_text(artifact.code, encoding="utf-8")

    src_path = worktree / source_file_rel
    if not src_path.exists():
        return 125, f"source file missing: {source_file_rel}"

    bin_path = build_dir / "bisect_bin"
    compile_cmd = [
        "clang", "-fsanitize=address", "-O0",
        str(src_path), str(driver_path),
        "-o", str(bin_path),
    ]
    try:
        subprocess.run(compile_cmd, capture_output=True, check=True, timeout=120)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return 125, "build failed"

    bwrap_cmd = [
        "bwrap", "--unshare-all", "--unshare-net", "--die-with-parent",
        "--cap-drop", "ALL", "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(build_dir), "/work",
        "--proc", "/proc", "--dev", "/dev",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "/work/bisect_bin",
    ]
    try:
        result = subprocess.run(
            bwrap_cmd, capture_output=True, timeout=60,
        )
        return result.returncode, ""
    except (subprocess.TimeoutExpired, OSError) as exc:
        return 125, f"bwrap error: {exc}"


def run_git_bisect_in_bwrap(
    repo_dir: Path,
    good_ref: str,
    bad_ref: str,
    *,
    source_file_rel: str,
    pov_bytes: bytes,
    work_dir: Path,
    dangerously_execute_created_code: bool = False,
) -> BisectReport:
    """Live binary-search bisection in an isolated git worktree + bwrap."""
    if not dangerously_execute_created_code:
        raise PermissionError(
            "Live bisection requires dangerously_execute_created_code=True"
        )

    _validate_ref(good_ref)
    _validate_ref(bad_ref)
    commits = _get_commits(repo_dir, good_ref, bad_ref)
    if not commits:
        return BisectReport(
            repo_dir=str(repo_dir),
            good_ref=good_ref,
            bad_ref=bad_ref,
            total_commits_in_range=0,
            culprit_commit=None,
            culprit_subject="",
            steps=[],
            mode="live_bwrap",
            bisect_script="",
        )

    wt_path = work_dir / "wt"
    build_dir = work_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    steps: list[BisectStep] = []
    culprit: str | None = None

    try:
        # Create isolated detached worktree.
        _git(repo_dir, "worktree", "add", "--detach", str(wt_path), good_ref)

        lo, hi = 0, len(commits) - 1
        step_num = 0
        while lo <= hi:
            step_num += 1
            mid = (lo + hi) // 2
            sha = commits[mid]
            _git(wt_path, "checkout", "--detach", sha)

            t0 = time.monotonic()
            exit_code, note = _run_bwrap_probe(wt_path, build_dir, source_file_rel, pov_bytes)
            elapsed = time.monotonic() - t0

            if exit_code == 125:
                status: Literal["good", "bad", "skip", "error"] = "skip"
                note = note or "build failed / skipped"
            elif exit_code == 0:
                status = "good"
            else:
                status = "bad"

            steps.append(BisectStep(
                step=step_num,
                commit_sha=sha,
                status=status,
                exit_code=exit_code,
                elapsed_secs=elapsed,
                note=note,
            ))

            if status == "skip":
                # Treat as unknown; narrow conservatively toward bad side.
                lo = mid + 1
            elif status == "good":
                lo = mid + 1
            else:  # bad
                culprit = sha
                hi = mid - 1
    finally:
        # ALWAYS remove the worktree.
        try:
            _git(repo_dir, "worktree", "remove", "--force", str(wt_path))
        except subprocess.CalledProcessError:
            shutil.rmtree(wt_path, ignore_errors=True)

    culprit_subject = _get_subject(repo_dir, culprit) if culprit else ""
    return BisectReport(
        repo_dir=str(repo_dir),
        good_ref=good_ref,
        bad_ref=bad_ref,
        total_commits_in_range=len(commits),
        culprit_commit=culprit,
        culprit_subject=culprit_subject,
        steps=steps,
        mode="live_bwrap",
        bisect_script="",
    )
