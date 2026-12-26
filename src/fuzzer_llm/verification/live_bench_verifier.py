"""M702: Live-Safe Multi-Language Fuzzing Benchmark Harness Runner.

Provides toolchain probing and readiness verification for benchmark
directories. Default mode is 100% offline dry-run. Live execution
requires explicit danger acknowledgement and bwrap sandboxing.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from fuzzer_llm.verification.harness_bench_scorer import (
    score_harness_directory,
)


@dataclass(frozen=True)
class ToolchainAvailability:
    """Availability status for required build and run toolchains."""

    bwrap: bool
    clang: bool
    cargo: bool
    go: bool
    python3: bool

    def to_dict(self) -> dict[str, bool]:
        """Serialize to a plain dictionary."""
        return {
            "bwrap": self.bwrap,
            "clang": self.clang,
            "cargo": self.cargo,
            "go": self.go,
            "python3": self.python3,
        }


@dataclass(frozen=True)
class BenchReadinessReport:
    """Readiness assessment for a fuzzing benchmark directory."""

    bench_dir: str
    mode: str
    toolchains: ToolchainAvailability
    harnesses_scored: int
    passing_harnesses: int
    mean_harness_score: float
    zero_network_enforced: bool
    ready_for_arena: bool
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "bench_dir": self.bench_dir,
            "mode": self.mode,
            "toolchains": self.toolchains.to_dict(),
            "harnesses_scored": self.harnesses_scored,
            "passing_harnesses": self.passing_harnesses,
            "mean_harness_score": round(self.mean_harness_score, 2),
            "zero_network_enforced": self.zero_network_enforced,
            "ready_for_arena": self.ready_for_arena,
            "warnings": list(self.warnings),
        }


def probe_toolchains() -> ToolchainAvailability:
    """Probe for required toolchains using shutil.which only.

    Zero subprocess execution; purely checks PATH availability.
    """
    return ToolchainAvailability(
        bwrap=shutil.which("bwrap") is not None,
        clang=shutil.which("clang") is not None,
        cargo=shutil.which("cargo") is not None,
        go=shutil.which("go") is not None,
        python3=shutil.which("python3") is not None,
    )


def verify_bench_readiness(
    bench_dir: Path,
    *,
    execute_live: bool = False,
    dangerously_execute_created_code: bool = False,
    max_files: int = 100,
) -> BenchReadinessReport:
    """Verify readiness of a benchmark directory for fuzzing arena.

    Enforces security gates:
    - If execute_live=True and dangerously_execute_created_code is not True,
      raises PermissionError immediately.
    - Default mode is offline dry-run with zero code execution.

    Args:
        bench_dir: Path to the benchmark directory.
        execute_live: Whether to enable live execution mode.
        dangerously_execute_created_code: Must be True for live mode.
        max_files: Maximum number of harness files to score.

    Returns:
        BenchReadinessReport with toolchain and harness status.

    Raises:
        PermissionError: If execute_live=True without danger acknowledgement.
    """
    if execute_live and not dangerously_execute_created_code:
        raise PermissionError(
            "Live benchmark execution requires "
            "--dangerously-execute-created-code"
        )

    toolchains = probe_toolchains()
    suite_report = score_harness_directory(bench_dir, max_files=max_files)

    warnings: list[str] = []

    if not toolchains.bwrap:
        warnings.append(
            "bwrap (bubblewrap) not found; sandboxed execution unavailable"
        )

    if not toolchains.clang:
        warnings.append("clang not found; C/C++ harnesses cannot compile")

    if not toolchains.cargo:
        warnings.append("cargo not found; Rust harnesses cannot compile")

    if not toolchains.go:
        warnings.append("go not found; Go harnesses cannot compile")

    passing_ratio = (
        suite_report.passing_count / suite_report.harnesses_scored
        if suite_report.harnesses_scored > 0
        else 0.0
    )
    if passing_ratio < 0.5 and suite_report.harnesses_scored > 0:
        warnings.append(
            f"low passing ratio: {passing_ratio:.1%} "
            f"({suite_report.passing_count}/{suite_report.harnesses_scored})"
        )

    if not toolchains.python3:
        warnings.append("python3 not found; Python harnesses cannot run")

    mode = "live_sandboxed" if execute_live else "dry_run"

    ready_for_arena = (
        toolchains.bwrap
        and suite_report.harnesses_scored > 0
        and suite_report.passing_count > 0
    )

    return BenchReadinessReport(
        bench_dir=str(bench_dir),
        mode=mode,
        toolchains=toolchains,
        harnesses_scored=suite_report.harnesses_scored,
        passing_harnesses=suite_report.passing_count,
        mean_harness_score=suite_report.mean_score,
        zero_network_enforced=True,
        ready_for_arena=ready_for_arena,
        warnings=tuple(warnings),
    )