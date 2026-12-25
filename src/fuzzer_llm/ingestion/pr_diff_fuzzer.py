"""PR/commit diff directed fuzzing planner.

This module maps unified git diffs directly onto prioritized fuzz targets,
spatial range hazards, and metamorphic oracle candidates. It is a fast,
zero-execution analyzer inspired by CIFuzz / ClusterFuzzLite and RamFuzz.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.range_violation import (
    analyze_file_range_hazards,
)
from fuzzer_llm.oracles.metamorphic import discover_oracle_candidates

_DIFF_GIT_RE = re.compile(r"^diff --git a/(?P<a>.+) b/(?P<b>.+)$")
_PLUS_HEADER_RE = re.compile(r"^\+\+\+ b/(?P<path>.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -(?P<a_start>\d+)(?:,(?P<a_count>\d+))? \+(?P<b_start>\d+)(?:,(?P<b_count>\d+))? @@")


@dataclass
class DiffHunkRange:
    """A single added-line range within a parsed diff hunk."""

    file_path: str
    start_line: int
    line_count: int
    added_lines: list[tuple[int, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "start_line": self.start_line,
            "line_count": self.line_count,
            "added_lines": self.added_lines,
        }


@dataclass
class PrFuzzTarget:
    """A prioritized fuzz target derived from a changed source file."""

    file_path: str
    language: str
    changed_lines: list[int]
    risk_score: float
    hazards: list[dict[str, Any]]
    oracle_candidates: list[dict[str, Any]]
    suggested_seeds_hex: list[str]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "changed_lines": self.changed_lines,
            "risk_score": round(self.risk_score, 3),
            "hazards": self.hazards,
            "oracle_candidates": self.oracle_candidates,
            "suggested_seeds_hex": self.suggested_seeds_hex,
            "rationale": self.rationale,
        }


@dataclass
class PrFuzzPlan:
    """A complete directed fuzzing plan for a PR or commit diff."""

    source_root: str
    base_ref: str
    head_ref: str
    changed_files_count: int
    targets: list[PrFuzzTarget]
    recommended_duration_secs: int
    recommended_workers: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_root": self.source_root,
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "changed_files_count": self.changed_files_count,
            "targets": [target.to_dict() for target in self.targets],
            "recommended_duration_secs": self.recommended_duration_secs,
            "recommended_workers": self.recommended_workers,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("## 🎯 Directed Fuzzing Plan")
        lines.append("")
        lines.append(f"- **Source root:** `{self.source_root}`")
        lines.append(f"- **Base ref:** `{self.base_ref}`")
        lines.append(f"- **Head ref:** `{self.head_ref}`")
        lines.append(f"- **Changed files:** {self.changed_files_count}")
        lines.append(f"- **Recommended duration:** {self.recommended_duration_secs}s")
        lines.append(f"- **Recommended workers:** {self.recommended_workers}")
        lines.append("")
        lines.append("| File | Risk | Lines | Hazards | Oracles | CLI |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for target in self.targets:
            badge = "🔴" if target.risk_score >= 7.0 else "🟠" if target.risk_score >= 4.0 else "🟢"
            changed = ", ".join(str(n) for n in target.changed_lines) or "—"
            cli = (
                f"`fuzzerllm fuzz --target {target.file_path} "
                f"--seeds {target.suggested_seeds_hex[0] if target.suggested_seeds_hex else 'none'}`"
            )
            lines.append(
                f"| `{target.file_path}` | {badge} {target.risk_score:.1f} | {changed} "
                f"| {len(target.hazards)} | {len(target.oracle_candidates)} | {cli} |"
            )
        return "\n".join(lines)


def _is_safe_path(path: str) -> bool:
    if not path or path.startswith("/") or path.startswith("\\"):
        return False
    parts = path.replace("\\", "/").split("/")
    return ".." not in parts


def parse_unified_diff(diff_text: str) -> list[DiffHunkRange]:
    """Parse a unified git diff into per-file added-line ranges.

    Rejects path traversal (``..`` or absolute paths) in diff headers.
    """
    ranges: list[DiffHunkRange] = []
    current_file: str | None = None
    current_start = 0
    current_line = 0
    current_added: list[tuple[int, str]] = []

    def _flush() -> None:
        nonlocal current_file, current_start, current_line, current_added
        if current_file is not None and current_added:
            ranges.append(
                DiffHunkRange(
                    file_path=current_file,
                    start_line=current_start,
                    line_count=len(current_added),
                    added_lines=current_added,
                )
            )
        current_file = None
        current_start = 0
        current_line = 0
        current_added = []

    for raw_line in diff_text.splitlines():
        git_match = _DIFF_GIT_RE.match(raw_line)
        if git_match:
            _flush()
            continue
        plus_match = _PLUS_HEADER_RE.match(raw_line)
        if plus_match:
            path = plus_match.group("path")
            if not _is_safe_path(path):
                raise ValueError(f"Unsafe path in diff header: {path!r}")
            current_file = path
            continue
        if current_file is None:
            continue
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_start = int(hunk_match.group("b_start"))
            current_line = current_start
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current_added.append((current_line, raw_line[1:]))
            current_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        elif raw_line.startswith(" "):
            current_line += 1
    _flush()
    return ranges


def collect_git_diff(source_root: Path, base_ref: str = "HEAD~1", head_ref: str = "HEAD") -> str:
    """Run ``git diff`` between two refs, raising ``RuntimeError`` on failure."""
    result = subprocess.run(
        ["git", "-C", str(source_root), "diff", "--unified=0", base_ref, head_ref],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git diff failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def _language_for_path(file_path: str) -> str:
    suffix = Path(file_path).suffix.lower()
    return {
        ".py": "python",
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".hpp": "cpp",
        ".go": "go",
        ".rs": "rust",
        ".js": "js",
        ".ts": "ts",
        ".tsx": "ts",
    }.get(suffix, "unknown")


def _risk_for_hazard(hazard: Any) -> float:
    return float(getattr(hazard, "risk_score", 0.0))


def plan_pr_fuzzing(
    source_root: Path,
    diff_text: str,
    *,
    base_ref: str = "base",
    head_ref: str = "head",
    proximity_lines: int = 15,
) -> PrFuzzPlan:
    """Build a directed fuzzing plan from a unified git diff."""
    ranges = parse_unified_diff(diff_text)

    grouped: dict[str, list[DiffHunkRange]] = {}
    for rng in ranges:
        grouped.setdefault(rng.file_path, []).append(rng)

    oracle_candidates = discover_oracle_candidates(source_root)
    root_resolved = source_root.resolve()

    targets: list[PrFuzzTarget] = []
    for file_path, file_ranges in grouped.items():
        abs_path = source_root / file_path
        resolved = abs_path.resolve()
        if not resolved.is_relative_to(root_resolved):
            continue
        if not resolved.is_file():
            continue

        changed_lines: list[int] = []
        for rng in file_ranges:
            changed_lines.extend(line for line, _ in rng.added_lines)
        changed_lines = sorted(set(changed_lines))
        changed_set = set(changed_lines)

        hints = analyze_file_range_hazards(abs_path, source_root)
        hazards: list[dict[str, Any]] = []
        risk = 0.0
        for hint in hints:
            line = int(getattr(hint, "line", 0))
            if any(abs(line - changed) <= proximity_lines for changed in changed_lines):
                hazard_dict = hint.to_dict()
                hazards.append(hazard_dict)
                score = _risk_for_hazard(hint)
                if line in changed_set:
                    score *= 2.0
                risk += min(score, 10.0)

        file_oracles = [
            oracle.to_dict()
            for oracle in oracle_candidates
            if Path(oracle.file_path).resolve() == resolved
        ]

        seeds = [
            hint.to_dict().get("boundary_values", [])
            for hint in hints
            if any(abs(int(getattr(hint, "line", 0)) - changed) <= proximity_lines for changed in changed_lines)
        ]
        suggested_seeds_hex: list[str] = []
        for values in seeds:
            for value in values:
                try:
                    suggested_seeds_hex.append(f"0x{int(value):08x}")
                except (ValueError, TypeError):
                    continue
        suggested_seeds_hex = sorted(set(suggested_seeds_hex))

        risk_score = min(round(risk, 3), 10.0)
        rationale = (
            f"{len(changed_lines)} changed line(s); {len(hazards)} nearby hazard(s); "
            f"{len(file_oracles)} metamorphic oracle(s)."
        )

        targets.append(
            PrFuzzTarget(
                file_path=file_path,
                language=_language_for_path(file_path),
                changed_lines=changed_lines,
                risk_score=risk_score,
                hazards=hazards,
                oracle_candidates=file_oracles,
                suggested_seeds_hex=suggested_seeds_hex,
                rationale=rationale,
            )
        )

    targets.sort(key=lambda t: (-t.risk_score, t.file_path))

    top_risk = targets[0].risk_score if targets else 0.0
    duration = 120 + int((top_risk / 10.0) * 780)
    recommended_duration_secs = max(120, min(900, duration))
    recommended_workers = min(8, max(1, (len(targets) + 1) // 2))

    return PrFuzzPlan(
        source_root=str(source_root),
        base_ref=base_ref,
        head_ref=head_ref,
        changed_files_count=len(grouped),
        targets=targets,
        recommended_duration_secs=recommended_duration_secs,
        recommended_workers=recommended_workers,
    )


def plan_pr_fuzzing_from_git(
    source_root: Path,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
) -> PrFuzzPlan:
    """Collect a git diff and build a directed fuzzing plan from it."""
    diff_text = collect_git_diff(source_root, base_ref=base_ref, head_ref=head_ref)
    return plan_pr_fuzzing(source_root, diff_text, base_ref=base_ref, head_ref=head_ref)
