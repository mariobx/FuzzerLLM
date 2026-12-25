"""Dual-binary live bwrap security patch verifier."""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

__all__ = [
    "PatchVerdict",
    "ReplayOutcome",
    "PatchVerificationReport",
    "verify_c_security_patch",
]

PatchVerdict = Literal[
    "PATCH_VERIFIED",
    "PATCH_INCOMPLETE",
    "POC_NOT_REPRODUCED",
    "PATCH_REGRESSION",
    "COMPILE_ERROR",
]


@dataclass(frozen=True)
class ReplayOutcome:
    label: str
    crashed: bool
    returncode: int
    duration_secs: float
    stderr_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "crashed": self.crashed,
            "returncode": self.returncode,
            "duration_secs": self.duration_secs,
            "stderr_snippet": self.stderr_snippet,
        }


@dataclass(frozen=True)
class PatchVerificationReport:
    verdict: PatchVerdict
    pre_patch_poc: ReplayOutcome
    post_patch_poc: ReplayOutcome
    benign_total: int
    benign_passed: int
    benign_failures: list[ReplayOutcome] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "pre_patch_poc": self.pre_patch_poc.to_dict(),
            "post_patch_poc": self.post_patch_poc.to_dict(),
            "benign_total": self.benign_total,
            "benign_passed": self.benign_passed,
            "benign_failures": [o.to_dict() for o in self.benign_failures],
            "error": self.error,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Patch Verification: {self.verdict}",
            "",
            f"- Pre-patch PoC crashed: {self.pre_patch_poc.crashed}",
            f"- Post-patch PoC crashed: {self.post_patch_poc.crashed}",
            f"- Benign seeds: {self.benign_passed}/{self.benign_total} passed",
        ]
        if self.error:
            lines.append(f"- Error: {self.error}")
        if self.benign_failures:
            lines.append("")
            lines.append("## Benign Failures")
            for o in self.benign_failures:
                lines.append(f"- {o.label}: rc={o.returncode}")
        return "\n".join(lines)


def _compile(
    work_dir: str,
    source_name: str,
    bin_name: str,
    language: Literal["c", "cpp"],
) -> tuple[bool, str]:
    compiler = "clang++" if language == "cpp" else "clang"
    cmd = [
        compiler,
        "-fsanitize=fuzzer,address,undefined",
        "-g",
        "-O1",
        "-fno-omit-frame-pointer",
        "-o",
        f"{work_dir}/{bin_name}",
        f"{work_dir}/{source_name}",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
            cwd=work_dir,
        )
    except subprocess.TimeoutExpired:
        return False, "compilation timed out"
    if proc.returncode != 0:
        return False, proc.stderr[-2000:]
    return True, ""


def _replay_seed(
    work_dir: str,
    bin_name: str,
    seed_name: str,
    seed_bytes: bytes,
    label: str,
    timeout_secs: float,
) -> ReplayOutcome:
    seed_path = f"{work_dir}/seeds/{seed_name}"
    with open(seed_path, "wb") as f:
        f.write(seed_bytes)

    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        work_dir,
        "/work",
        "--chdir",
        "/work",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "--setenv",
        "UBSAN_OPTIONS",
        "halt_on_error=1:print_stacktrace=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        f"/work/{bin_name}",
        f"/work/seeds/{seed_name}",
    ]
    import time

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
        )
    except subprocess.TimeoutExpired:
        duration = time.monotonic() - start
        return ReplayOutcome(
            label=label,
            crashed=True,
            returncode=-1,
            duration_secs=duration,
            stderr_snippet="timeout",
        )
    duration = time.monotonic() - start
    stderr = proc.stderr
    crashed = (
        proc.returncode != 0
        or "SUMMARY:" in stderr
        or "AddressSanitizer:" in stderr
        or "UndefinedBehaviorSanitizer:" in stderr
        or "Deadly signal" in stderr
    )
    return ReplayOutcome(
        label=label,
        crashed=crashed,
        returncode=proc.returncode,
        duration_secs=duration,
        stderr_snippet=stderr[-2000:],
    )


def verify_c_security_patch(
    *,
    pre_patch_source: str,
    post_patch_source: str,
    poc_seed: bytes,
    benign_seeds: Sequence[bytes] = (),
    language: Literal["c", "cpp"] = "c",
    timeout_secs: float = 15.0,
    dangerously_execute_created_code: bool = False,
) -> PatchVerificationReport:
    if not dangerously_execute_created_code:
        raise PermissionError(
            "live patch verification requires dangerously_execute_created_code=True"
        )

    ext = "cpp" if language == "cpp" else "c"
    with tempfile.TemporaryDirectory() as work_dir:
        with open(f"{work_dir}/pre_patch.{ext}", "w") as f:
            f.write(pre_patch_source)
        with open(f"{work_dir}/post_patch.{ext}", "w") as f:
            f.write(post_patch_source)

        import os

        os.makedirs(f"{work_dir}/seeds", exist_ok=True)

        ok_pre, err_pre = _compile(work_dir, f"pre_patch.{ext}", "pre_bin", language)
        if not ok_pre:
            return PatchVerificationReport(
                verdict="COMPILE_ERROR",
                pre_patch_poc=ReplayOutcome("pre_poc", False, -1, 0.0, err_pre),
                post_patch_poc=ReplayOutcome("post_poc", False, -1, 0.0, ""),
                benign_total=0,
                benign_passed=0,
                error=f"pre-patch compile failed: {err_pre}",
            )

        ok_post, err_post = _compile(work_dir, f"post_patch.{ext}", "post_bin", language)
        if not ok_post:
            return PatchVerificationReport(
                verdict="COMPILE_ERROR",
                pre_patch_poc=ReplayOutcome("pre_poc", False, -1, 0.0, ""),
                post_patch_poc=ReplayOutcome("post_poc", False, -1, 0.0, err_post),
                benign_total=0,
                benign_passed=0,
                error=f"post-patch compile failed: {err_post}",
            )

        pre_poc = _replay_seed(
            work_dir, "pre_bin", "poc_seed", poc_seed, "pre_poc", timeout_secs
        )
        post_poc = _replay_seed(
            work_dir, "post_bin", "poc_seed", poc_seed, "post_poc", timeout_secs
        )

        benign_failures: list[ReplayOutcome] = []
        benign_passed = 0
        for i, seed in enumerate(benign_seeds):
            outcome = _replay_seed(
                work_dir,
                "post_bin",
                f"benign_{i}",
                seed,
                f"benign_{i}",
                timeout_secs,
            )
            if outcome.crashed:
                benign_failures.append(outcome)
            else:
                benign_passed += 1

        if not pre_poc.crashed:
            verdict: PatchVerdict = "POC_NOT_REPRODUCED"
        elif post_poc.crashed:
            verdict = "PATCH_INCOMPLETE"
        elif benign_failures:
            verdict = "PATCH_REGRESSION"
        else:
            verdict = "PATCH_VERIFIED"

        return PatchVerificationReport(
            verdict=verdict,
            pre_patch_poc=pre_poc,
            post_patch_poc=post_poc,
            benign_total=len(benign_seeds),
            benign_passed=benign_passed,
            benign_failures=benign_failures,
        )
