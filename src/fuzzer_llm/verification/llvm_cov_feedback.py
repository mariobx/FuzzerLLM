"""LLVM-Cov Coverage-Gap & Blocker-to-Seed Feedback Synthesizer (M264).

This module is entirely static/offline. It never executes the target program.
It consumes LLVM ``llvm-cov export`` JSON (or simple ``{line_no: hit_count}``
maps) together with the target source code, locates frontier branch guards
sitting directly before uncovered basic blocks, ranks the uncovered gaps by
risk, and synthesizes targeted seeds, libFuzzer ``.dict`` entries, and
structured LLM plateau-breaking prompt briefs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.branch_solver import (
    BranchPredicate,
    SolvedSeed,
    extract_branch_predicates,
    solve_predicates_to_seeds,
)

_BRANCH_KEYWORDS = ("if", "elif", "switch", "case")
_GUARD_OPERATORS = ("==", "!=", "<=", ">=", "<<", ">>", "===", "!=")
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]+")
_QUOTED_RE = re.compile(r"""['"]([^'"]+?)['"]""")


@dataclass
class UncoveredGap:
    """A contiguous run of uncovered source lines bounded by a branch guard."""

    file_path: str
    guard_line: int
    uncovered_start_line: int
    uncovered_end_line: int
    uncovered_line_count: int
    guard_snippet: str
    extracted_predicates: list[dict[str, Any]] = field(default_factory=list)
    priority_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the gap."""

        return {
            "file_path": self.file_path,
            "guard_line": self.guard_line,
            "uncovered_start_line": self.uncovered_start_line,
            "uncovered_end_line": self.uncovered_end_line,
            "uncovered_line_count": self.uncovered_line_count,
            "guard_snippet": self.guard_snippet,
            "extracted_predicates": self.extracted_predicates,
            "priority_score": round(self.priority_score, 4),
        }


@dataclass
class BranchCoveragePoint:
    """A single branch with taken / not-taken execution counts."""

    file_path: str
    line: int
    col: int
    taken_count: int
    not_taken_count: int

    @property
    def is_partial(self) -> bool:
        """Return True when exactly one side of the branch has executed."""

        return (self.taken_count > 0) != (self.not_taken_count > 0)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the branch point."""

        return {
            "file_path": self.file_path,
            "line": self.line,
            "col": self.col,
            "taken_count": self.taken_count,
            "not_taken_count": self.not_taken_count,
            "is_partial": self.is_partial,
        }


@dataclass
class LlvmCovFeedbackPlan:
    """The full coverage-gap analysis and seed-synthesis plan."""

    source_file: str = ""
    total_executable_lines: int = 0
    covered_lines: int = 0
    line_coverage_pct: float = 0.0
    gaps: list[UncoveredGap] = field(default_factory=list)
    synthesized_seeds: list[dict[str, Any]] = field(default_factory=list)
    dictionary_tokens: list[str] = field(default_factory=list)
    llm_prompt_brief: str = ""
    branches_covered: int = 0
    branches_total: int = 0
    branch_coverage_pct: float = 0.0
    partial_branches: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the plan."""

        return {
            "source_file": self.source_file,
            "total_executable_lines": self.total_executable_lines,
            "covered_lines": self.covered_lines,
            "line_coverage_pct": round(self.line_coverage_pct, 4),
            "gaps": [gap.to_dict() for gap in self.gaps],
            "synthesized_seeds": self.synthesized_seeds,
            "dictionary_tokens": self.dictionary_tokens,
            "llm_prompt_brief": self.llm_prompt_brief,
            "branches_covered": self.branches_covered,
            "branches_total": self.branches_total,
            "branch_coverage_pct": round(self.branch_coverage_pct, 4),
            "partial_branches": self.partial_branches,
        }

    def to_markdown(self) -> str:
        """Render the plan as a Markdown report."""

        lines: list[str] = []
        lines.append("# LLVM-Cov Coverage-Gap Feedback Report")
        lines.append("")
        lines.append(f"- **Source file:** `{self.source_file}`")
        lines.append(f"- **Total executable lines:** {self.total_executable_lines}")
        lines.append(f"- **Covered lines:** {self.covered_lines}")
        lines.append(f"- **Line coverage:** {self.line_coverage_pct:.2f}%")
        lines.append(f"- **Uncovered gaps:** {len(self.gaps)}")
        lines.append(f"- **Synthesized seeds:** {len(self.synthesized_seeds)}")
        lines.append(f"- **Dictionary tokens:** {len(self.dictionary_tokens)}")
        lines.append("")

        if self.gaps:
            lines.append("## Uncovered Gaps")
            lines.append("")
            lines.append("| Priority | Guard line | Uncovered range | Guard snippet |")
            lines.append("| ---: | ---: | --- | :--- |")
            for idx, gap in enumerate(self.gaps, start=1):
                snippet = gap.guard_snippet.strip().replace("|", "\\|")
                lines.append(
                    f"| {idx} ({gap.priority_score:.2f}) "
                    f"| {gap.guard_line} "
                    f"| {gap.uncovered_start_line}-{gap.uncovered_end_line} "
                    f"| `{snippet}` |"
                )
            lines.append("")

        if self.synthesized_seeds:
            lines.append("## Synthesized Seeds")
            lines.append("")
            for seed in self.synthesized_seeds:
                lines.append(
                    f"- **{seed.get('name', 'seed')}** "
                    f"({len(seed.get('satisfied_predicates', []))} predicates, "
                    f"{len(seed.get('payload', b''))} bytes)"
                )
            lines.append("")

        if self.dictionary_tokens:
            lines.append("## Dictionary Tokens")
            lines.append("")
            lines.append("```dict")
            for token in self.dictionary_tokens:
                lines.append(f'"{token}"')
            lines.append("```")
            lines.append("")

        if self.llm_prompt_brief:
            lines.append("## LLM Plateau-Breaking Brief")
            lines.append("")
            lines.append(self.llm_prompt_brief)
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


def parse_llvm_cov_json(cov_json: dict[str, Any]) -> dict[str, dict[int, int]]:
    """Parse LLVM ``llvm-cov export`` JSON into ``{filename: {line: max_hits}}``.

    Supports the standard ``--format=text`` layout where ``data[0]["files"]``
    holds per-file ``filename`` and ``segments`` (``[line, col, count,
    has_count, ...]``), as well as the compact ``{"files": {name: {line:
    hits}}}`` mapping.
    """

    result: dict[str, dict[int, int]] = {}

    if "files" in cov_json and isinstance(cov_json["files"], dict):
        for name, line_map in cov_json["files"].items():
            parsed: dict[int, int] = {}
            for raw_line, hits in line_map.items():
                try:
                    line_no = int(raw_line)
                except (TypeError, ValueError):
                    continue
                try:
                    count = int(hits)
                except (TypeError, ValueError):
                    continue
                current = parsed.get(line_no, 0)
                parsed[line_no] = max(current, count)
            result[str(name)] = parsed
        return result

    data = cov_json.get("data")
    if not isinstance(data, list) or not data:
        return result

    for file_entry in data[0].get("files", []):
        filename = file_entry.get("filename")
        if not filename:
            continue
        parsed: dict[int, int] = {}
        for segment in file_entry.get("segments", []):
            if not isinstance(segment, list) or len(segment) < 4:
                continue
            line_no, count, has_count = segment[0], segment[2], segment[3]
            if not isinstance(line_no, int) or not isinstance(count, int):
                continue
            if has_count and count >= 0:
                current = parsed.get(line_no, 0)
                parsed[line_no] = max(current, count)
        result[str(filename)] = parsed

    return result


def parse_llvm_cov_branches(
    cov_json: dict[str, Any], target_file: str | None = None
) -> tuple[int, int, list[BranchCoveragePoint]]:
    """Return ``(covered_sides, total_sides, partial_branches)`` from llvm-cov JSON."""

    covered = 0
    total = 0
    partials: list[BranchCoveragePoint] = []
    for entry in cov_json.get("data", []):
        if not isinstance(entry, dict):
            continue
        for f in entry.get("files", []):
            if not isinstance(f, dict):
                continue
            fp = str(f.get("filename") or f.get("file") or "")
            if target_file is not None and fp != target_file:
                continue
            for b in f.get("branches", []):
                if not isinstance(b, list) or len(b) < 6:
                    continue
                try:
                    line = int(b[0] or 0)
                    col = int(b[1] or 0)
                    taken = int(b[4] or 0)
                    not_taken = int(b[5] or 0)
                except (TypeError, ValueError):
                    continue
                total += 2
                covered += int(taken > 0) + int(not_taken > 0)
                pt = BranchCoveragePoint(
                    file_path=fp,
                    line=line,
                    col=col,
                    taken_count=taken,
                    not_taken_count=not_taken,
                )
                if pt.is_partial:
                    partials.append(pt)
    return covered, total, partials

def _is_guard_line(text: str) -> bool:
    """Return ``True`` when ``text`` looks like a branch guard statement."""

    stripped = text.strip()
    if not stripped:
        return False

    leading = stripped[: -len(stripped.lstrip())]
    code = stripped[len(leading) :]
    first_token = re.split(r"[ (={<!>&|]", code, maxsplit=1)[0].lower()
    if first_token in _BRANCH_KEYWORDS:
        return True

    if any(op in code for op in _GUARD_OPERATORS):
        return True

    lowered = code.lower()
    return bool("memcmp" in lowered or "strncmp" in lowered or "strcmp" in lowered)


def _extract_predicates(
    source_lines: list[str], guard_line: int, target_line: int
) -> list[BranchPredicate]:
    """Extract branch predicates from the guard line preceding ``target_line``."""

    start = max(0, guard_line - 3)
    end = min(len(source_lines), guard_line + 1)
    context = "\n".join(source_lines[start:end])
    try:
        predicates = extract_branch_predicates(
            context, language="c", target_line=target_line
        )
    except Exception:
        predicates = []
    return predicates


def _extract_dictionary_tokens(text: str) -> list[str]:
    """Extract quoted string and hex dictionary tokens from ``text``."""

    tokens: list[str] = []
    seen: set[str] = set()
    for match in _QUOTED_RE.finditer(text):
        value = match.group(1)
        if value and value not in seen:
            seen.add(value)
            tokens.append(value)
    for match in _HEX_RE.finditer(text):
        value = match.group(0)
        if value not in seen:
            seen.add(value)
            tokens.append(value)
    return tokens


def _rank_gap(gap: UncoveredGap, predicates: list[BranchPredicate]) -> float:
    """Rank a gap by a simple risk heuristic (higher is riskier)."""

    length_factor = min(gap.uncovered_line_count, 20)
    guard_factor = 1.0 if _is_guard_line(gap.guard_snippet) else 0.0
    predicate_factor = min(len(predicates), 5)
    score = 0.4 * length_factor + 2.0 * guard_factor + 0.8 * predicate_factor
    return float(score)


def analyze_llvm_cov_gaps(
    source_path: Path | str | dict[str, Any],
    line_hits: dict[int, int] | None = None,
    *,
    max_seeds: int = 12,
    cov_json: dict[str, Any] | None = None,
) -> LlvmCovFeedbackPlan:
    """Analyze line and branch coverage gaps; accepts llvm-cov JSON as first arg."""

    if isinstance(source_path, dict) and line_hits is None:
        c, t, partials = parse_llvm_cov_branches(source_path)
        return LlvmCovFeedbackPlan(
            branches_covered=c,
            branches_total=t,
            branch_coverage_pct=round(100.0 * c / t, 2) if t else 0.0,
            partial_branches=[p.to_dict() for p in partials],
        )
    plan = _analyze_line_gaps(source_path, line_hits or {}, max_seeds=max_seeds)
    if cov_json is not None:
        c, t, partials = parse_llvm_cov_branches(cov_json)
        plan.branches_covered = c
        plan.branches_total = t
        plan.branch_coverage_pct = round(100.0 * c / t, 2) if t else 0.0
        plan.partial_branches = [p.to_dict() for p in partials]
    return plan


def _analyze_line_gaps(
    source_path: Path,
    line_hits: dict[int, int],
    *,
    max_seeds: int = 12,
) -> LlvmCovFeedbackPlan:
    """Analyze coverage gaps and synthesize targeted seeds and dictionary tokens."""

    source_path = Path(source_path)
    source_text = source_path.read_text(encoding="utf-8", errors="replace")
    source_lines = source_text.splitlines()

    total_executable_lines = len(line_hits)
    covered_lines = sum(1 for count in line_hits.values() if count > 0)
    line_coverage_pct = (
        round((covered_lines / total_executable_lines) * 100.0, 2)
        if total_executable_lines
        else 0.0
    )

    sorted_lines = sorted(line_hits.keys())
    uncovered_runs: list[list[int]] = []
    current_run: list[int] = []
    for line_no in sorted_lines:
        if line_hits.get(line_no, 0) == 0:
            current_run.append(line_no)
        else:
            if current_run:
                uncovered_runs.append(current_run)
            current_run = []
    if current_run:
        uncovered_runs.append(current_run)

    gaps: list[UncoveredGap] = []
    all_predicates: list[BranchPredicate] = []
    for run in uncovered_runs:
        if not run:
            continue
        uncovered_start_line = run[0]
        uncovered_end_line = run[-1]
        guard_line = uncovered_start_line - 1
        if guard_line < 1 or guard_line > len(source_lines):
            continue
        guard_snippet = source_lines[guard_line - 1]
        if not _is_guard_line(guard_snippet):
            fallback = guard_line - 1
            while fallback >= 1 and not _is_guard_line(source_lines[fallback - 1]):
                fallback -= 1
            if fallback < 1:
                continue
            guard_line = fallback
            guard_snippet = source_lines[guard_line - 1]

        predicates = _extract_predicates(source_lines, guard_line, uncovered_start_line)
        all_predicates.extend(predicates)

        gap = UncoveredGap(
            file_path=str(source_path),
            guard_line=guard_line,
            uncovered_start_line=uncovered_start_line,
            uncovered_end_line=uncovered_end_line,
            uncovered_line_count=uncovered_end_line - uncovered_start_line + 1,
            guard_snippet=guard_snippet,
            extracted_predicates=[p.to_dict() for p in predicates],
        )
        gap.priority_score = _rank_gap(gap, predicates)
        gaps.append(gap)

    gaps.sort(key=lambda g: g.priority_score, reverse=True)
    gaps = gaps[:max_seeds]

    seeds = solve_predicates_to_seeds(all_predicates, max_seeds=max_seeds)
    synthesized_seeds = [seed.to_dict() for seed in seeds]

    dictionary_tokens: list[str] = []
    seen_tokens: set[str] = set()
    for gap in gaps:
        for token in _extract_dictionary_tokens(gap.guard_snippet):
            if token not in seen_tokens:
                seen_tokens.add(token)
                dictionary_tokens.append(token)

    llm_prompt_brief = _render_prompt_brief(source_path, line_coverage_pct, gaps, seeds)

    return LlvmCovFeedbackPlan(
        source_file=str(source_path),
        total_executable_lines=total_executable_lines,
        covered_lines=covered_lines,
        line_coverage_pct=line_coverage_pct,
        gaps=gaps,
        synthesized_seeds=synthesized_seeds,
        dictionary_tokens=dictionary_tokens,
        llm_prompt_brief=llm_prompt_brief,
    )


def _line_index(line: str) -> int:
    """Return the 1-based source line number for a given source line."""

    return 0


def _render_prompt_brief(
    source_path: Path,
    line_coverage_pct: float,
    gaps: list[UncoveredGap],
    seeds: list[SolvedSeed],
) -> str:
    """Render a structured LLM plateau-breaking prompt brief."""

    brief_lines: list[str] = []
    brief_lines.append("# LLM Plateau-Breaking Brief")
    brief_lines.append("")
    brief_lines.append(f"**Target:** `{source_path}`")
    brief_lines.append(f"**Current line coverage:** {line_coverage_pct:.2f}%")
    brief_lines.append(f"**Frontier gaps identified:** {len(gaps)}")
    brief_lines.append(f"**Directed seeds synthesized:** {len(seeds)}")
    brief_lines.append("")
    brief_lines.append(
        "The fuzzer is plateauing. Drive execution into the following uncovered "
        "basic blocks by satisfying the branch guards listed below. Prefer the "
        "highest-priority gaps first."
    )
    brief_lines.append("")

    if gaps:
        brief_lines.append("## Priority Gaps")
        brief_lines.append("")
        for idx, gap in enumerate(gaps, start=1):
            brief_lines.append(
                f"{idx}. **{gap.file_path}:{gap.uncovered_start_line}-{gap.uncovered_end_line}** "
                f"(priority {gap.priority_score:.2f}) guarded at line {gap.guard_line}"
            )
            if gap.extracted_predicates:
                brief_lines.append("   - Predicates:")
                for predicate in gap.extracted_predicates:
                    brief_lines.append(f"     - {predicate}")
        brief_lines.append("")

    if seeds:
        brief_lines.append("## Synthesized Seeds")
        brief_lines.append("")
        for seed in seeds:
            brief_lines.append(
                f"- **{seed.name}** ({seed.solver_backend}): "
                f"satisfies {', '.join(seed.satisfied_predicates) or 'none'}"
            )
        brief_lines.append("")

    brief_lines.append("## Directive")
    brief_lines.append(
        "Evolve the corpus toward these guards. Inject the synthesized seeds, "
        "add the dictionary tokens to the libFuzzer `.dict`, and re-run until "
        "the frontier blocks are covered."
    )
    brief_lines.append("")

    return "\n".join(brief_lines)


def write_llvm_cov_feedback(
    plan: LlvmCovFeedbackPlan, out_dir: Path
) -> dict[str, Any]:
    """Write seeds, dictionary, and Markdown report to ``out_dir``."""

    out_dir = Path(out_dir)
    seeds_dir = out_dir / "feedback_seeds"
    seeds_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    seed_paths: list[Path] = []
    for seed in plan.synthesized_seeds:
        raw_payload = seed.get("payload")
        if isinstance(raw_payload, bytes):
            payload = raw_payload
        elif isinstance(seed.get("data_hex"), str):
            payload = bytes.fromhex(seed["data_hex"])
        elif isinstance(seed.get("payload_hex"), str):
            payload = bytes.fromhex(seed["payload_hex"])
        else:
            payload = b""
        name = seed.get("name", "seed")
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        seed_file = seeds_dir / f"{safe_name}.bin"
        seed_file.write_bytes(payload)
        seed_paths.append(seed_file)

    dict_path = out_dir / "feedback.dict"
    dict_lines = [f'"{token}"' for token in plan.dictionary_tokens]
    dict_path.write_text(
        "\n".join(dict_lines) + ("\n" if dict_lines else ""), encoding="utf-8"
    )

    report_path = out_dir / "coverage_feedback.md"
    report_path.write_text(plan.to_markdown(), encoding="utf-8")

    return {
        "seeds_dir": str(seeds_dir),
        "seed_files": [str(path) for path in seed_paths],
        "dictionary_file": str(dict_path),
        "report_file": str(report_path),
        "seeds_written": len(seed_paths),
        "dictionary_tokens_written": len(plan.dictionary_tokens),
    }
