import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

try:
    import yaml  # type: ignore[import-untyped]
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False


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
    introspector_entries: list["FuzzIntrospectorEntry"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_analyzed": self.files_analyzed,
            "total_estimated_edges": self.total_estimated_edges,
            "total_recommended_duration_secs": self.total_recommended_duration_secs,
            "targets": [t.to_dict() for t in self.targets],
            "introspector_entries": [e.to_dict() for e in self.introspector_entries],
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
        if self.introspector_entries:
            rows.append("")
            rows.append("### Fuzz Introspector Reachability")
            rows.append("| Function | File | Complexity | Static Reach | Runtime Cov | Blocked |")
            rows.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for e in self.introspector_entries:
                rows.append(
                    f"| {e.function_name} | {e.file_path} | {e.cyclomatic_complexity} | "
                    f"{e.static_reachability:.2f} | {e.runtime_coverage:.2f} | {'YES' if e.blocked else 'no'} |"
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


# ---------------------------------------------------------------------------
# Wave D M509: FuzzIntrospector JSON/YAML reachability importer
# ---------------------------------------------------------------------------


@dataclass
class FuzzIntrospectorEntry:
    """A single function entry parsed from a Fuzz Introspector summary file."""

    function_name: str
    file_path: str = ""
    cyclomatic_complexity: int = 1
    static_reachability: float = 0.0
    runtime_coverage: float = 0.0
    blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "function_name": self.function_name,
            "file_path": self.file_path,
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "static_reachability": self.static_reachability,
            "runtime_coverage": self.runtime_coverage,
            "blocked": self.blocked,
        }


def _normalize_percentage(value: Any) -> float:
    """Normalize a reachability/coverage value that may be 0-1 or 0-100."""
    try:
        fval = float(value)
    except (TypeError, ValueError):
        return 0.0
    if fval > 1.0:
        fval /= 100.0
    # Clamp to [0.0, 1.0]
    return max(0.0, min(1.0, fval))


def _extract_function_dicts(data: Any) -> list[dict[str, Any]]:
    """Extract a list of function dicts from various Fuzz Introspector JSON shapes."""
    if isinstance(data, list):
        # Plain list of function dicts
        return [item for item in data if isinstance(item, dict)]

    if isinstance(data, dict):
        # Shape 1: {"functions": [...]}
        functions = data.get("functions")
        if isinstance(functions, list):
            return [item for item in functions if isinstance(item, dict)]

        # Shape 2: {"MergedProjectProfile": {"all-functions": [...]}}
        merged = data.get("MergedProjectProfile")
        if isinstance(merged, dict):
            all_funcs = merged.get("all-functions")
            if isinstance(all_funcs, list):
                return [item for item in all_funcs if isinstance(item, dict)]

        # Shape 3: {"all-functions": [...]} at top level
        all_funcs_top = data.get("all-functions")
        if isinstance(all_funcs_top, list):
            return [item for item in all_funcs_top if isinstance(item, dict)]

    return []


def _parse_yaml_fallback(text: str) -> Any:
    """Minimal YAML line parser fallback when PyYAML is not installed.

    Handles the simple key-value and list structures commonly found in
    Fuzz Introspector YAML output. Not a full YAML spec implementation.
    """
    result: dict[str, Any] = {}
    current_list_key: str | None = None
    current_item: dict[str, Any] = {}

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue

        stripped = line.lstrip()
        len(line) - len(stripped)

        # List item: "- key: value" or just "- value"
        if stripped.startswith("- "):
            content = stripped[2:].strip()
            if current_list_key is not None and current_item:
                result.setdefault(current_list_key, []).append(current_item)
                current_item = {}

            # Check if it's a key-value pair in the list item
            kv_match = re.match(r"^([\w_-]+)\s*:\s*(.*)", content)
            if kv_match:
                key = kv_match.group(1)
                val_str = kv_match.group(2).strip().strip("\"'")
                current_item[key] = _coerce_scalar(val_str)
            else:
                # Simple scalar in list
                if current_list_key is not None:
                    result.setdefault(current_list_key, []).append(_coerce_scalar(content))
            continue

        # Key-value pair at top level or nested
        kv_match = re.match(r"^([\w_-]+)\s*:\s*(.*)", stripped)
        if kv_match:
            key = kv_match.group(1)
            val_str = kv_match.group(2).strip().strip("\"'")

            if val_str == "" or val_str is None:
                # Could be a list or nested dict on following lines
                current_list_key = key
                result[key] = []
            else:
                current_list_key = None
                result[key] = _coerce_scalar(val_str)

    # Flush remaining item
    if current_list_key is not None and current_item:
        result.setdefault(current_list_key, []).append(current_item)

    return result


def _coerce_scalar(value: str) -> Any:
    """Coerce a string scalar to int/float/bool/str."""
    if value.lower() in ("true", "yes"):
        return True
    if value.lower() in ("false", "no"):
        return False
    if value.lower() in ("null", "none", "~"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value


def _build_entry_from_dict(raw: dict[str, Any]) -> FuzzIntrospectorEntry | None:
    """Build a FuzzIntrospectorEntry from a raw function dictionary."""
    # Extract function name from various possible keys
    func_name = (
        raw.get("Function")
        or raw.get("function_name")
        or raw.get("name")
        or raw.get("FuncName")
        or ""
    )
    if not func_name:
        return None

    # Extract file path
    file_path = (
        raw.get("filename")
        or raw.get("file_path")
        or raw.get("File")
        or raw.get("source_file")
        or ""
    )

    # Extract cyclomatic complexity
    cc_raw = (
        raw.get("CyclomaticComplexity")
        or raw.get("cyclomatic_complexity")
        or raw.get("complexity")
        or 1
    )
    try:
        cyclomatic_complexity = int(cc_raw)
    except (TypeError, ValueError):
        cyclomatic_complexity = 1

    # Extract static reachability
    sr_raw = (
        raw.get("StaticReachability")
        or raw.get("static_reachability")
        or raw.get("reachability")
        or 0.0
    )
    static_reachability = _normalize_percentage(sr_raw)

    # Extract runtime coverage
    rc_raw = (
        raw.get("RuntimeCoverage")
        or raw.get("runtime_coverage")
        or raw.get("coverage")
        or raw.get("line_coverage")
        or 0.0
    )
    runtime_coverage = _normalize_percentage(rc_raw)

    # Extract explicit blocked flag
    explicit_blocked = bool(
        raw.get("blocked")
        or raw.get("is_blocked")
        or False
    )

    # Determine if entry is blocked:
    # - Explicit blocked flag, OR
    # - static_reachability > 0.0 but runtime_coverage == 0.0
    computed_blocked = (static_reachability > 0.0 and runtime_coverage == 0.0)
    blocked = explicit_blocked or computed_blocked

    return FuzzIntrospectorEntry(
        function_name=str(func_name),
        file_path=str(file_path),
        cyclomatic_complexity=cyclomatic_complexity,
        static_reachability=static_reachability,
        runtime_coverage=runtime_coverage,
        blocked=blocked,
    )


def parse_fuzz_introspector_summary(path: Path) -> list[FuzzIntrospectorEntry]:
    """Parse a Fuzz Introspector summary file (JSON or YAML) into entries.

    Supports multiple JSON shapes:
      - {"functions": [...]}
      - {"MergedProjectProfile": {"all-functions": [...]}}
      - Plain list of function dicts

    For YAML, uses PyYAML if available, otherwise falls back to a simple
    line-based parser for basic structures.

    Normalizes percentages > 1.0 by dividing by 100. Sets blocked=True if
    static_reachability > 0.0 and runtime_coverage == 0.0, or if an explicit
    blocked flag is present.
    """
    text = path.read_text(errors="ignore")

    # Determine format: try JSON first, then YAML
    data: Any = None
    suffix = path.suffix.lower()

    if suffix in (".yaml", ".yml"):
        # Explicitly YAML
        if _HAS_YAML:
            data = yaml.safe_load(text)
        else:
            data = _parse_yaml_fallback(text)
    elif suffix == ".json":
        # Explicitly JSON
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # Might be YAML with .json extension (unlikely but handle gracefully)
            if _HAS_YAML:
                data = yaml.safe_load(text)
            else:
                data = _parse_yaml_fallback(text)
    else:
        # Unknown extension: try JSON first, then YAML
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            if _HAS_YAML:
                try:
                    data = yaml.safe_load(text)
                except Exception:
                    data = None
            else:
                data = _parse_yaml_fallback(text)

    if data is None:
        return []

    # Extract function dicts from the parsed structure
    func_dicts = _extract_function_dicts(data)

    entries: list[FuzzIntrospectorEntry] = []
    for raw in func_dicts:
        entry = _build_entry_from_dict(raw)
        if entry is not None:
            entries.append(entry)

    return entries


def apply_introspector_to_report(
    report: RepoCoverageCeilingReport,
    entries: list[FuzzIntrospectorEntry],
) -> RepoCoverageCeilingReport:
    """Attach FuzzIntrospector entries to an existing coverage report.

    Creates a new RepoCoverageCeilingReport with introspector_entries populated,
    keeping all existing fields intact.
    """
    return RepoCoverageCeilingReport(
        files_analyzed=report.files_analyzed,
        total_estimated_edges=report.total_estimated_edges,
        total_recommended_duration_secs=report.total_recommended_duration_secs,
        targets=list(report.targets),
        introspector_entries=list(entries),
    )


__all__ = [
    "TargetComplexityEstimate",
    "RepoCoverageCeilingReport",
    "estimate_source_complexity",
    "estimate_directory_coverage_ceiling",
    "FuzzIntrospectorEntry",
    "parse_fuzz_introspector_summary",
    "apply_introspector_to_report",
]