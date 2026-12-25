import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal


@dataclass(frozen=True)
class TargetComplexityEstimate:
    file_path: str
    language: str
    lines_of_code: int
    decision_points: int
    cyclomatic_complexity: int
    estimated_edges: int
    recommended_min_seeds: int
    recommended_duration_secs: int
    difficulty_tier: Literal["TRIVIAL", "MODERATE", "COMPLEX", "DEEP_PARSER"]

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()}


@dataclass(frozen=True)
class RepoCoverageCeilingReport:
    files_analyzed: int
    total_estimated_edges: int
    total_recommended_duration_secs: int
    targets: list[TargetComplexityEstimate]

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_analyzed": self.files_analyzed,
            "total_estimated_edges": self.total_estimated_edges,
            "total_recommended_duration_secs": self.total_recommended_duration_secs,
            "targets": [t.to_dict() for t in self.targets],
        }

    def to_markdown(self) -> str:
        header = "| File | Lang | LOC | Complexity | Edges | Min Seeds | Min Secs | Tier |\n"
        sep = "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
        rows = []
        for t in self.targets:
            rows.append(
                f"| {t.file_path} | {t.language} | {t.lines_of_code} | "
                f"{t.cyclomatic_complexity} | {t.estimated_edges} | "
                f"{t.recommended_min_seeds} | {t.recommended_duration_secs} | {t.difficulty_tier} |"
            )
        return header + sep + "\n".join(rows)


# ReDoS-safe regex patterns: bounded word boundaries, no nested quantifiers
DECISION_PATTERNS: Final[list[str]] = [
    r"\b(?:if|elif|else\s+if|for|while|case|catch|except|match)\b",
    r"&&",
    r"\|\|",
    r"\?",
]


def _get_language(path: str) -> str:
    ext = Path(path).suffix.lower()
    mapping = {
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".hpp": "cpp",
        ".rs": "rust",
        ".go": "go",
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
    }
    return mapping.get(ext, "unknown")


def estimate_source_complexity(
    source: str, *, file_path: str = "<memory>", language: str = "auto"
) -> TargetComplexityEstimate:
    if language == "auto":
        language = _get_language(file_path)

    # ReDoS Safety: Strip NUL, cap lines, truncate line length
    lines = source.replace("\x00", "").splitlines()[:4000]
    clean_lines = []
    for line in lines:
        truncated = line[:1024]
        # Simple comment stripping (non-nested)
        stripped = re.sub(r"//.*|#.*", "", truncated).strip()
        if stripped:
            clean_lines.append(stripped)

    loc = len(clean_lines)
    decision_points = 0
    for line in clean_lines:
        for pattern in DECISION_PATTERNS:
            decision_points += len(re.findall(pattern, line))

    complexity = decision_points + 1
    edges = max(1, decision_points * 2 + 1)
    seeds = max(4, min(64, decision_points // 2 + 4))
    duration = max(30, min(3600, edges * 3))

    if decision_points < 5:
        tier = "TRIVIAL"
    elif decision_points < 20:
        tier = "MODERATE"
    elif decision_points < 60:
        tier = "COMPLEX"
    else:
        tier = "DEEP_PARSER"

    return TargetComplexityEstimate(
        file_path=file_path,
        language=language,
        lines_of_code=loc,
        decision_points=decision_points,
        cyclomatic_complexity=complexity,
        estimated_edges=edges,
        recommended_min_seeds=seeds,
        recommended_duration_secs=duration,
        difficulty_tier=tier,
    )


def estimate_directory_coverage_ceiling(
    root_dir: Path, *, max_files: int = 200
) -> RepoCoverageCeilingReport:
    targets: list[TargetComplexityEstimate] = []
    extensions = {".c", ".h", ".cpp", ".cc", ".hpp", ".rs", ".go", ".py", ".js", ".ts"}

    for path in root_dir.rglob("*"):
        if len(targets) >= max_files:
            break
        if path.is_file() and path.suffix in extensions:
            try:
                content = path.read_text(errors="ignore")
                targets.append(estimate_source_complexity(content, file_path=str(path)))
            except Exception:
                continue

    targets.sort(key=lambda x: x.estimated_edges, reverse=True)

    return RepoCoverageCeilingReport(
        files_analyzed=len(targets),
        total_estimated_edges=sum(t.estimated_edges for t in targets),
        total_recommended_duration_secs=sum(t.recommended_duration_secs for t in targets),
        targets=targets,
    )


__all__ = [
    "TargetComplexityEstimate",
    "RepoCoverageCeilingReport",
    "estimate_source_complexity",
    "estimate_directory_coverage_ceiling",
]
