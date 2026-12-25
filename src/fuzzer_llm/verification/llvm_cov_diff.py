"""Line-by-line LCOV coverage regression diff engine.

Pure standard-library, deterministic, offline comparison of two LCOV coverage
reports.  Designed for PR coverage gates, harness A/B comparisons, and
continuous fuzzing regression checks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "FileCoverageDelta",
    "CoverageDiffReport",
    "parse_lcov_by_file",
    "diff_lcov_reports",
]

# Matches a single LCOV data line.  We only care about FN lines (function
# coverage) and LINE lines (line coverage).  FN lines carry a function name and
# a hit count; LINE lines carry a line number and a hit count.  Everything
# else is ignored.  The regex is linear-time and free of catastrophic
# backtracking.
_FN_LINE_RE = re.compile(r"^FN:(\d+),(.+?)\s*$")
_FN_HIT_RE = re.compile(r"^(\d+)\s*$")
_DA_LINE_RE = re.compile(r"^DA:(\d+),(-?\d+)")


def _parse_fn_hits(value: str) -> int:
    """Return the hit count for an FN line, defaulting to 0 on malformed input."""
    match = _FN_HIT_RE.match(value.strip())
    if match is None:
        return 0
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return 0


def parse_lcov_by_file(lcov_text: str) -> dict[str, tuple[set[int], set[int]]]:
    """Parse LCOV text into ``{file_path: (covered_lines, executable_lines)}``.

    Malformed, corrupt, or NUL-containing lines are silently ignored so the
    parser never raises on adversarial or truncated input.  Runs in linear
    time relative to the input size.
    """
    result: dict[str, tuple[set[int], set[int]]] = {}
    current_file: str | None = None
    covered: set[int] = set()
    executable: set[int] = set()

    for raw_line in lcov_text.split("\n"):
        # Guard against NUL bytes and carriage returns that would otherwise
        # corrupt line-number parsing.
        if "\x00" in raw_line or "\r" in raw_line:
            if raw_line.strip() == "end_of_record":
                if current_file is not None:
                    if current_file in result:
                        existing_covered, existing_executable = result[current_file]
                        existing_covered |= covered
                        existing_executable |= executable
                    else:
                        result[current_file] = (covered, executable)
                current_file = None
                covered = set()
                executable = set()
            continue

        if raw_line.startswith("SF:"):
            if current_file is not None:
                if current_file in result:
                    existing_covered, existing_executable = result[current_file]
                    existing_covered |= covered
                    existing_executable |= executable
                else:
                    result[current_file] = (covered, executable)
            current_file = raw_line[3:].strip()
            covered = set()
            executable = set()
        elif raw_line == "end_of_record":
            if current_file is not None:
                if current_file in result:
                    existing_covered, existing_executable = result[current_file]
                    existing_covered |= covered
                    existing_executable |= executable
                else:
                    result[current_file] = (covered, executable)
            current_file = None
            covered = set()
            executable = set()
        elif current_file is not None:
            fn_match = _FN_LINE_RE.match(raw_line)
            if fn_match is not None:
                hits = _parse_fn_hits(fn_match.group(2))
                if hits > 0:
                    covered.add(int(fn_match.group(1)))
                continue

            line_match = _DA_LINE_RE.match(raw_line[:4096])
            if line_match is not None:
                try:
                    line_no = int(line_match.group(1))
                    hits = int(line_match.group(2))
                except (TypeError, ValueError):
                    continue
                if line_no > 0:
                    executable.add(line_no)
                    if hits > 0:
                        covered.add(line_no)
                continue

    # Flush any trailing record that lacked an explicit end_of_record marker.
    if current_file is not None:
        if current_file in result:
            existing_covered, existing_executable = result[current_file]
            existing_covered |= covered
            existing_executable |= executable
        else:
            result[current_file] = (covered, executable)

    return result


@dataclass(frozen=True)
class FileCoverageDelta:
    """Per-file coverage comparison between baseline and candidate reports."""

    file_path: str
    baseline_covered: int
    candidate_covered: int
    total_lines: int
    gained_lines: list[int]
    lost_lines: list[int]
    delta_pct: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "file_path": self.file_path,
            "baseline_covered": self.baseline_covered,
            "candidate_covered": self.candidate_covered,
            "total_lines": self.total_lines,
            "gained_lines": list(self.gained_lines),
            "lost_lines": list(self.lost_lines),
            "delta_pct": self.delta_pct,
        }


@dataclass(frozen=True)
class CoverageDiffReport:
    """Aggregate coverage comparison between baseline and candidate reports."""

    baseline_label: str
    candidate_label: str
    baseline_covered_total: int
    candidate_covered_total: int
    total_lines: int
    baseline_pct: float
    candidate_pct: float
    delta_pct: float
    total_gained_lines: int
    total_lost_lines: int
    verdict: Literal["IMPROVED", "REGRESSED", "UNCHANGED"]
    files: list[FileCoverageDelta]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "baseline_label": self.baseline_label,
            "candidate_label": self.candidate_label,
            "baseline_covered_total": self.baseline_covered_total,
            "candidate_covered_total": self.candidate_covered_total,
            "total_lines": self.total_lines,
            "baseline_pct": self.baseline_pct,
            "candidate_pct": self.candidate_pct,
            "delta_pct": self.delta_pct,
            "total_gained_lines": self.total_gained_lines,
            "total_lost_lines": self.total_lost_lines,
            "verdict": self.verdict,
            "files": [file.to_dict() for file in self.files],
        }

    def to_markdown(self) -> str:
        """Return a GitHub PR comment Markdown summary with a per-file table."""
        verdict_emoji = {
            "IMPROVED": "✅",
            "REGRESSED": "🔴",
            "UNCHANGED": "⚪",
        }.get(self.verdict, "⚪")

        lines: list[str] = []
        lines.append(f"{verdict_emoji} **Coverage {self.verdict}**")
        lines.append("")
        lines.append(f"- Baseline: `{self.baseline_pct:.2f}%` ({self.baseline_covered_total}/{self.total_lines} lines)")
        lines.append(f"- Candidate: `{self.candidate_pct:.2f}%` ({self.candidate_covered_total}/{self.total_lines} lines)")
        lines.append(f"- Delta: **{self.delta_pct:+.2f}%**")
        lines.append(f"- Lines gained: `{self.total_gained_lines}`, lost: `{self.total_lost_lines}`")
        lines.append("")
        lines.append("| File | Baseline | Candidate | Total | Gained | Lost | Δ% |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for file in self.files:
            lines.append(
                f"| `{file.file_path}` | {file.baseline_covered} | {file.candidate_covered} "
                f"| {file.total_lines} | {len(file.gained_lines)} | {len(file.lost_lines)} | {file.delta_pct:+.2f} |"
            )
        lines.append("")
        return "\n".join(lines)


def _safe_pct(covered: int, total: int) -> float:
    """Return coverage percentage, guarding against division by zero."""
    if total <= 0:
        return 0.0
    return (covered / total) * 100.0


def diff_lcov_reports(
    baseline_lcov: str,
    candidate_lcov: str,
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
    regression_threshold_pct: float = -1.0,
) -> CoverageDiffReport:
    """Compute a line-by-line coverage diff between two LCOV reports.

    The verdict is derived from the percentage delta and the net gained/lost
    line counts:

    - ``REGRESSED`` if ``delta_pct <= regression_threshold_pct`` or
      (``total_lost_lines > total_gained_lines`` and ``delta_pct < 0``).
    - ``IMPROVED`` if ``delta_pct > 0`` or ``total_gained_lines > total_lost_lines``.
    - otherwise ``UNCHANGED``.
    """
    baseline_by_file = parse_lcov_by_file(baseline_lcov)
    candidate_by_file = parse_lcov_by_file(candidate_lcov)

    all_files = set(baseline_by_file) | set(candidate_by_file)

    file_deltas: list[FileCoverageDelta] = []
    baseline_covered_total = 0
    candidate_covered_total = 0
    total_lines = 0
    total_gained_lines = 0
    total_lost_lines = 0

    for file_path in all_files:
        baseline_covered, baseline_exec = baseline_by_file.get(file_path, (set(), set()))
        candidate_covered, candidate_exec = candidate_by_file.get(file_path, (set(), set()))

        executable = baseline_exec | candidate_exec
        total = len(executable)

        gained = sorted(candidate_covered - baseline_covered)
        lost = sorted(baseline_covered - candidate_covered)

        baseline_covered_total += len(baseline_covered)
        candidate_covered_total += len(candidate_covered)
        total_lines += total
        total_gained_lines += len(gained)
        total_lost_lines += len(lost)

        baseline_pct = _safe_pct(len(baseline_covered), total)
        candidate_pct = _safe_pct(len(candidate_covered), total)
        delta_pct = candidate_pct - baseline_pct

        file_deltas.append(
            FileCoverageDelta(
                file_path=file_path,
                baseline_covered=len(baseline_covered),
                candidate_covered=len(candidate_covered),
                total_lines=total,
                gained_lines=gained,
                lost_lines=lost,
                delta_pct=delta_pct,
            )
        )

    # Sort by absolute delta descending, then by file path ascending for
    # deterministic output.
    file_deltas.sort(key=lambda item: (-abs(item.delta_pct), item.file_path))

    baseline_pct = _safe_pct(baseline_covered_total, total_lines)
    candidate_pct = _safe_pct(candidate_covered_total, total_lines)
    delta_pct = candidate_pct - baseline_pct

    if delta_pct <= regression_threshold_pct or (total_lost_lines > total_gained_lines and delta_pct < 0):
        verdict: Literal["IMPROVED", "REGRESSED", "UNCHANGED"] = "REGRESSED"
    elif delta_pct > 0 or total_gained_lines > total_lost_lines:
        verdict = "IMPROVED"
    else:
        verdict = "UNCHANGED"

    return CoverageDiffReport(
        baseline_label=baseline_label,
        candidate_label=candidate_label,
        baseline_covered_total=baseline_covered_total,
        candidate_covered_total=candidate_covered_total,
        total_lines=total_lines,
        baseline_pct=baseline_pct,
        candidate_pct=candidate_pct,
        delta_pct=delta_pct,
        total_gained_lines=total_gained_lines,
        total_lost_lines=total_lost_lines,
        verdict=verdict,
        files=file_deltas,
    )
