"""M263 Sandboxed Differential & Cross-Version Oracle Runner.

Compares two executables or two implementations (e.g., reference vs optimized
C binary, or old vs new version) over a seed corpus inside zero-network
``bwrap`` sandboxes, detecting behavioral/output/exit-code divergences.
"""

from __future__ import annotations

import hashlib
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "ExecutionOutcome",
    "DivergenceFinding",
    "DifferentialReport",
    "compare_outcomes",
    "run_binary_in_bwrap",
    "run_differential_campaign",
    "format_differential_markdown",
]

_PREVIEW_LIMIT = 200


@dataclass
class ExecutionOutcome:
    """Captures the observable result of a single sandboxed binary run."""

    exit_code: int
    stdout_sha256: str
    stdout_preview: str
    stderr_preview: str
    timed_out: bool = False
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "stdout_sha256": self.stdout_sha256,
            "stdout_preview": self.stdout_preview,
            "stderr_preview": self.stderr_preview,
            "timed_out": self.timed_out,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class DivergenceFinding:
    """A single behavioral divergence between two execution outcomes."""

    seed_name: str
    seed_size: int
    kind: Literal[
        "exit_code_mismatch",
        "stdout_mismatch",
        "timeout_asymmetry",
        "crash_asymmetry",
    ]
    left: ExecutionOutcome
    right: ExecutionOutcome
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_name": self.seed_name,
            "seed_size": self.seed_size,
            "kind": self.kind,
            "left": self.left.to_dict(),
            "right": self.right.to_dict(),
            "summary": self.summary,
        }


@dataclass
class DifferentialReport:
    """Aggregated results of a differential campaign."""

    left_label: str
    right_label: str
    seeds_tested: int
    agreements: int
    divergences: list[DivergenceFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "left_label": self.left_label,
            "right_label": self.right_label,
            "seeds_tested": self.seeds_tested,
            "agreements": self.agreements,
            "divergences": [d.to_dict() for d in self.divergences],
        }

    def to_markdown(self) -> str:
        return format_differential_markdown(self)


def _is_crash(exit_code: int) -> bool:
    """Return True if the exit code indicates a signal/crash."""
    return exit_code < 0 or exit_code >= 128


def compare_outcomes(
    seed_name: str,
    seed_size: int,
    left: ExecutionOutcome,
    right: ExecutionOutcome,
) -> DivergenceFinding | None:
    """Compare two execution outcomes and classify any divergence.

    Returns ``None`` when the outcomes agree on timeout status, exit code,
    and stdout hash. Otherwise returns a ``DivergenceFinding`` with the
    most specific applicable kind.
    """
    if (
        left.timed_out == right.timed_out
        and left.exit_code == right.exit_code
        and left.stdout_sha256 == right.stdout_sha256
    ):
        return None

    if left.timed_out != right.timed_out:
        kind: Literal[
            "exit_code_mismatch",
            "stdout_mismatch",
            "timeout_asymmetry",
            "crash_asymmetry",
        ] = "timeout_asymmetry"
        summary = (
            f"Timeout asymmetry on '{seed_name}': "
            f"left timed_out={left.timed_out}, right timed_out={right.timed_out}"
        )
    elif _is_crash(left.exit_code) != _is_crash(right.exit_code):
        kind = "crash_asymmetry"
        summary = (
            f"Crash asymmetry on '{seed_name}': "
            f"left exit={left.exit_code} (crash={_is_crash(left.exit_code)}), "
            f"right exit={right.exit_code} (crash={_is_crash(right.exit_code)})"
        )
    elif left.exit_code != right.exit_code:
        kind = "exit_code_mismatch"
        summary = (
            f"Exit code mismatch on '{seed_name}': "
            f"left={left.exit_code}, right={right.exit_code}"
        )
    else:
        kind = "stdout_mismatch"
        summary = (
            f"Stdout mismatch on '{seed_name}': "
            f"left sha256={left.stdout_sha256[:16]}..., "
            f"right sha256={right.stdout_sha256[:16]}..."
        )

    return DivergenceFinding(
        seed_name=seed_name,
        seed_size=seed_size,
        kind=kind,
        left=left,
        right=right,
        summary=summary,
    )


def run_binary_in_bwrap(
    binary_path: Path,
    input_bytes: bytes,
    *,
    timeout_secs: float = 3.0,
) -> ExecutionOutcome:
    """Run ``binary_path`` inside a zero-network ``bwrap`` sandbox.

    The binary is invoked with ``input_bytes`` fed on stdin. The sandbox
    drops all capabilities, unshares all namespaces (including network),
    and binds only the necessary read-only paths.
    """
    argv = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind",
        str(binary_path.parent.resolve()),
        "/bin_dir",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        f"/bin_dir/{binary_path.name}",
    ]

    start = time.monotonic()
    timed_out = False
    stdout_bytes = b""
    stderr_bytes = b""
    exit_code = 0

    try:
        proc = subprocess.run(
            argv,
            input=input_bytes,
            capture_output=True,
            timeout=timeout_secs,
        )
        stdout_bytes = proc.stdout
        stderr_bytes = proc.stderr
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout_bytes = exc.stdout or b""
        stderr_bytes = exc.stderr or b""
        exit_code = -1

    elapsed_ms = (time.monotonic() - start) * 1000.0
    stdout_sha256 = hashlib.sha256(stdout_bytes).hexdigest()
    stdout_preview = stdout_bytes[:_PREVIEW_LIMIT].decode("utf-8", errors="replace")
    stderr_preview = stderr_bytes[:_PREVIEW_LIMIT].decode("utf-8", errors="replace")

    return ExecutionOutcome(
        exit_code=exit_code,
        stdout_sha256=stdout_sha256,
        stdout_preview=stdout_preview,
        stderr_preview=stderr_preview,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
    )


def run_differential_campaign(
    left_bin: Path,
    right_bin: Path,
    corpus_dir: Path,
    *,
    left_label: str = "reference",
    right_label: str = "candidate",
    timeout_secs: float = 3.0,
    max_seeds: int = 100,
    dangerously_execute_created_code: bool = False,
) -> DifferentialReport:
    """Run a full differential campaign comparing two binaries over a corpus.

    Raises ``PermissionError`` immediately if ``dangerously_execute_created_code``
    is not ``True``.
    """
    if not dangerously_execute_created_code:
        raise PermissionError(
            "Differential execution requires dangerously_execute_created_code=True"
        )

    seeds = sorted(
        p for p in corpus_dir.iterdir() if p.is_file()
    )[:max_seeds]

    agreements = 0
    divergences: list[DivergenceFinding] = []

    for seed_path in seeds:
        seed_name = seed_path.name
        seed_size = seed_path.stat().st_size
        input_bytes = seed_path.read_bytes()

        left_outcome = run_binary_in_bwrap(
            left_bin, input_bytes, timeout_secs=timeout_secs
        )
        right_outcome = run_binary_in_bwrap(
            right_bin, input_bytes, timeout_secs=timeout_secs
        )

        finding = compare_outcomes(
            seed_name, seed_size, left_outcome, right_outcome
        )
        if finding is None:
            agreements += 1
        else:
            divergences.append(finding)

    return DifferentialReport(
        left_label=left_label,
        right_label=right_label,
        seeds_tested=len(seeds),
        agreements=agreements,
        divergences=divergences,
    )


def format_differential_markdown(report: DifferentialReport) -> str:
    """Render a ``DifferentialReport`` as a Markdown document (pure/offline)."""
    lines: list[str] = []
    lines.append("# Differential Report")
    lines.append("")
    lines.append(f"- **Left:** {report.left_label}")
    lines.append(f"- **Right:** {report.right_label}")
    lines.append(f"- **Seeds tested:** {report.seeds_tested}")
    lines.append(f"- **Agreements:** {report.agreements}")
    lines.append(f"- **Divergences:** {len(report.divergences)}")
    lines.append("")

    if not report.divergences:
        lines.append("No divergences detected.")
        lines.append("")
        return "\n".join(lines)

    lines.append("## Divergences")
    lines.append("")
    lines.append("| Seed | Size | Kind | Summary |")
    lines.append("|------|------|------|---------|")
    for d in report.divergences:
        lines.append(
            f"| {d.seed_name} | {d.seed_size} | {d.kind} | {d.summary} |"
        )
    lines.append("")

    for d in report.divergences:
        lines.append(f"### {d.seed_name} — {d.kind}")
        lines.append("")
        lines.append(f"**Summary:** {d.summary}")
        lines.append("")
        lines.append("| | Left | Right |")
        lines.append("|---|------|-------|")
        lines.append(
            f"| exit_code | {d.left.exit_code} | {d.right.exit_code} |"
        )
        lines.append(
            f"| stdout_sha256 | {d.left.stdout_sha256[:16]}… | {d.right.stdout_sha256[:16]}… |"
        )
        lines.append(
            f"| timed_out | {d.left.timed_out} | {d.right.timed_out} |"
        )
        lines.append(
            f"| elapsed_ms | {d.left.elapsed_ms:.2f} | {d.right.elapsed_ms:.2f} |"
        )
        lines.append("")
        lines.append("<details>")
        lines.append("<summary>Stdout previews</summary>")
        lines.append("")
        lines.append("**Left:**")
        lines.append("")
        lines.append("```")
        lines.append(d.left.stdout_preview)
        lines.append("```")
        lines.append("")
        lines.append("**Right:**")
        lines.append("")
        lines.append("```")
        lines.append(d.right.stdout_preview)
        lines.append("```")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    return "\n".join(lines)
