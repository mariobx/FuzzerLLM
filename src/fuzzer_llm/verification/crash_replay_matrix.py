"""Multi-trial crash reproducibility & flakiness matrix.

Runs a PoV input against one or more compiled target builds (e.g. ASan, UBSan,
Release) across N isolated trials inside zero-network ``bwrap`` sandboxes and
classifies reproducibility as ``DETERMINISTIC``, ``FLAKY`` or ``UNREPRODUCIBLE``.

Pure standard library. Security-gated: execution requires
``dangerously_execute_created_code=True``.
"""

from __future__ import annotations

import shutil
import statistics
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from shutil import copy2
from typing import Any, Literal

__all__ = [
    "ReproVerdict",
    "ReplayTrialResult",
    "TargetReplaySummary",
    "CrashReplayMatrixReport",
    "classify_repro_verdict",
    "run_crash_replay_matrix",
]

ReproVerdict = Literal["DETERMINISTIC", "FLAKY", "UNREPRODUCIBLE"]

_MAX_TRIALS = 20
_MIN_TRIALS = 1
_DEFAULT_TRIALS = 3
_DEFAULT_TIMEOUT_SECS = 10.0
_ERROR_EXTRACT_CHARS = 300


def classify_repro_verdict(crashes: int, trials: int) -> ReproVerdict:
    """Classify reproducibility from observed crash counts.

    Args:
        crashes: Number of trials that crashed.
        trials: Total number of trials executed.

    Returns:
        ``"UNREPRODUCIBLE"`` if no trials or no crashes, ``"DETERMINISTIC"`` if
        every trial crashed, otherwise ``"FLAKY"``.
    """
    if trials <= 0 or crashes <= 0:
        return "UNREPRODUCIBLE"
    if crashes >= trials:
        return "DETERMINISTIC"
    return "FLAKY"


@dataclass(frozen=True)
class ReplayTrialResult:
    """Result of a single crash-replay trial."""

    trial_index: int
    crashed: bool
    exit_code: int
    duration_ms: float
    error_excerpt: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this trial."""
        return {
            "trial_index": self.trial_index,
            "crashed": self.crashed,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "error_excerpt": self.error_excerpt,
        }


@dataclass(frozen=True)
class TargetReplaySummary:
    """Aggregated results for a single target build."""

    build_label: str
    binary_path: str
    trials_run: int
    crashes_observed: int
    repro_rate_pct: float
    verdict: ReproVerdict
    median_duration_ms: float
    trials: list[ReplayTrialResult]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this summary."""
        return {
            "build_label": self.build_label,
            "binary_path": self.binary_path,
            "trials_run": self.trials_run,
            "crashes_observed": self.crashes_observed,
            "repro_rate_pct": self.repro_rate_pct,
            "verdict": self.verdict,
            "median_duration_ms": self.median_duration_ms,
            "trials": [trial.to_dict() for trial in self.trials],
        }


@dataclass(frozen=True)
class CrashReplayMatrixReport:
    """Full matrix report across all target builds."""

    pov_path: str
    pov_size_bytes: int
    overall_verdict: ReproVerdict
    builds: list[TargetReplaySummary]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this report."""
        return {
            "pov_path": self.pov_path,
            "pov_size_bytes": self.pov_size_bytes,
            "overall_verdict": self.overall_verdict,
            "builds": [build.to_dict() for build in self.builds],
        }

    def to_markdown(self) -> str:
        """Render this report as a Markdown table."""
        lines: list[str] = [
            "# Crash Reproducibility Matrix",
            "",
            f"- **PoV path:** `{self.pov_path}`",
            f"- **PoV size:** {self.pov_size_bytes} bytes",
            f"- **Overall verdict:** {self.overall_verdict}",
            "",
            "| Build | Binary | Trials | Crashes | Repro % | Median ms | Verdict |",
            "| --- | --- | ---: | ---: | ---: | ---: | --- |",
        ]
        for build in self.builds:
            lines.append(
                "| "
                f"{build.build_label} | "
                f"`{build.binary_path}` | "
                f"{build.trials_run} | "
                f"{build.crashes_observed} | "
                f"{build.repro_rate_pct:.1f} | "
                f"{build.median_duration_ms:.1f} | "
                f"{build.verdict} |"
            )
        return "\n".join(lines) + "\n"


def _run_single_trial(
    binary_path: Path,
    pov_path: Path,
    trial_index: int,
    timeout_secs: float,
) -> ReplayTrialResult:
    """Execute one trial of the binary against the PoV inside bwrap."""
    start = time.perf_counter()
    try:
        completed = subprocess.run(
            [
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
                "--ro-bind-try",
                "/lib64",
                "/lib64",
                "--ro-bind-try",
                "/bin",
                "/bin",
                "--bind",
                str(binary_path.parent),
                "/work",
                "--chdir",
                "/work",
                "--setenv",
                "ASAN_OPTIONS",
                "detect_leaks=0:abort_on_error=1",
                "--setenv",
                "LSAN_OPTIONS",
                "detect_leaks=0",
                "--setenv",
                "UBSAN_OPTIONS",
                "print_stacktrace=1:halt_on_error=1",
                "/work/target_bin",
                "/work/pov.bin",
            ],
            timeout=timeout_secs,
            capture_output=True,
            text=True,
        )
    except subprocess.TimeoutExpired:
        duration_ms = (time.perf_counter() - start) * 1000.0
        return ReplayTrialResult(
            trial_index=trial_index,
            crashed=True,
            exit_code=-1,
            duration_ms=duration_ms,
            error_excerpt="trial timed out",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        return ReplayTrialResult(
            trial_index=trial_index,
            crashed=False,
            exit_code=-1,
            duration_ms=duration_ms,
            error_excerpt=str(exc)[:_ERROR_EXTRACT_CHARS],
        )

    duration_ms = (time.perf_counter() - start) * 1000.0
    stderr = completed.stderr or ""
    error_excerpt = stderr[-_ERROR_EXTRACT_CHARS:] if stderr else ""
    return ReplayTrialResult(
        trial_index=trial_index,
        crashed=completed.returncode != 0,
        exit_code=completed.returncode,
        duration_ms=duration_ms,
        error_excerpt=error_excerpt,
    )


def run_crash_replay_matrix(
    builds: dict[str, Path],
    pov_path: Path,
    *,
    trials: int = _DEFAULT_TRIALS,
    timeout_secs: float = _DEFAULT_TIMEOUT_SECS,
    dangerously_execute_created_code: bool = False,
) -> CrashReplayMatrixReport:
    """Run crash-replay trials for each target build and classify reproducibility.

    Args:
        builds: Mapping of build label to binary path.
        pov_path: Path to the proof-of-value input.
        trials: Number of isolated trials per build (clamped to ``1..20``).
        timeout_secs: Per-trial wall-clock timeout in seconds.
        dangerously_execute_created_code: **Required security gate.** Must be
            ``True`` to execute arbitrary target binaries.

    Returns:
        A :class:`CrashReplayMatrixReport` summarizing all builds.

    Raises:
        PermissionError: If ``dangerously_execute_created_code`` is ``False``.
        RuntimeError: If ``bwrap`` is not installed on the host.
    """
    if not dangerously_execute_created_code:
        raise PermissionError(
            "crash replay matrix requires dangerously_execute_created_code=True"
        )
    if shutil.which("bwrap") is None:
        raise RuntimeError("bwrap is required for live crash replay")

    clamped_trials = max(_MIN_TRIALS, min(_MAX_TRIALS, trials))
    pov_path = Path(pov_path)
    pov_size_bytes = pov_path.stat().st_size

    summaries: list[TargetReplaySummary] = []
    for build_label, binary_path in builds.items():
        binary_path = Path(binary_path)
        with tempfile.TemporaryDirectory(prefix="crash_replay_") as work_dir:
            work_path = Path(work_dir)
            target_bin = work_path / "target_bin"
            pov_copy = work_path / "pov.bin"
            copy2(binary_path, target_bin)
            copy2(pov_path, pov_copy)
            target_bin.chmod(0o755)

            trial_results: list[ReplayTrialResult] = []
            for index in range(clamped_trials):
                trial_results.append(
                    _run_single_trial(target_bin, pov_copy, index, timeout_secs)
                )

        crashes_observed = sum(1 for t in trial_results if t.crashed)
        durations = [t.duration_ms for t in trial_results]
        median_duration = statistics.median(durations) if durations else 0.0
        repro_rate = (crashes_observed / clamped_trials) * 100.0
        verdict = classify_repro_verdict(crashes_observed, clamped_trials)

        summaries.append(
            TargetReplaySummary(
                build_label=build_label,
                binary_path=str(binary_path),
                trials_run=clamped_trials,
                crashes_observed=crashes_observed,
                repro_rate_pct=repro_rate,
                verdict=verdict,
                median_duration_ms=median_duration,
                trials=trial_results,
            )
        )

    if any(build.verdict == "DETERMINISTIC" for build in summaries):
        overall_verdict: ReproVerdict = "DETERMINISTIC"
    elif any(build.verdict == "FLAKY" for build in summaries):
        overall_verdict = "FLAKY"
    else:
        overall_verdict = "UNREPRODUCIBLE"

    return CrashReplayMatrixReport(
        pov_path=str(pov_path),
        pov_size_bytes=pov_size_bytes,
        overall_verdict=overall_verdict,
        builds=summaries,
    )
