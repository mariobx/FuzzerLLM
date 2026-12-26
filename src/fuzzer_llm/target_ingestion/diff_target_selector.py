"""M687: Unified Git-Diff Incremental PR Fuzz-Target Selector."""

from __future__ import annotations

from dataclasses import dataclass

_MAX_DIFF_CHARS = 262_144

_HOT_KEYWORDS: frozenset[str] = frozenset({
    "parse", "decode", "unpack", "deser", "auth", "token", "unsafe",
    "memcpy", "sql", "http", "json", "tlv", "route", "sanitiz", "bwrap",
})

_EXCLUDED_SUFFIXES: frozenset[str] = frozenset({
    ".md", ".lock", ".txt", ".rst", ".yml", ".yaml", ".toml",
})

_EXCLUDED_SUBSTRINGS: frozenset[str] = frozenset({
    "tests/", "test_", "_test.go", ".test.", "/docs/", "vendor/",
})

_FUNC_PREFIXES: tuple[str, ...] = ("def ", "fn ", "func ", "function ")

_MAX_TOP_K = 200


@dataclass(frozen=True)
class DiffFuzzTarget:
    """A single fuzz target derived from a diff."""

    file_path: str
    language: str
    function_hint: str
    added_lines: int
    removed_lines: int
    is_parser_or_security_hot: bool
    priority_score: float

    def to_dict(self) -> dict[str, object]:
        """Return a plain-dict representation."""
        return {
            "file_path": self.file_path,
            "language": self.language,
            "function_hint": self.function_hint,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "is_parser_or_security_hot": self.is_parser_or_security_hot,
            "priority_score": self.priority_score,
        }


@dataclass(frozen=True)
class DiffSelectionReport:
    """Aggregated report of fuzz-target selection from a unified diff."""

    files_changed: int
    total_added_lines: int
    total_removed_lines: int
    targets: tuple[DiffFuzzTarget, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a plain-dict representation."""
        return {
            "files_changed": self.files_changed,
            "total_added_lines": self.total_added_lines,
            "total_removed_lines": self.total_removed_lines,
            "targets": [t.to_dict() for t in self.targets],
        }


def _contains_hot_keyword(text: str) -> bool:
    """Return True if *text* contains any hot boundary keyword."""
    lower = text.lower()
    return any(kw in lower for kw in _HOT_KEYWORDS)


def _is_excluded_file(path: str) -> bool:
    """Return True if *path* should be skipped."""
    for suffix in _EXCLUDED_SUFFIXES:
        if path.endswith(suffix):
            return True
    return any(substr in path for substr in _EXCLUDED_SUBSTRINGS)


def _infer_language(path: str) -> str:
    """Return a language tag based on file extension."""
    if path.endswith(".py"):
        return "python"
    if path.endswith(".go"):
        return "go"
    if path.endswith(".rs"):
        return "rust"
    if path.endswith(".c") or path.endswith(".h"):
        return "c"
    if path.endswith(".cpp") or path.endswith(".hpp") or path.endswith(".cc"):
        return "cpp"
    if path.endswith(".js") or path.endswith(".ts"):
        return "javascript"
    if path.endswith(".java") or path.endswith(".kt"):
        return "jvm"
    return "unknown"


def _extract_func_from_context(context: str) -> str:
    """Extract a function-name token from a hunk-header context string."""
    for prefix in _FUNC_PREFIXES:
        idx = context.find(prefix)
        if idx != -1:
            rest = context[idx + len(prefix):]
            name = ""
            for ch in rest:
                if ch.isalnum() or ch == "_":
                    name += ch
                else:
                    break
            if name:
                return name
    tokens = context.strip()
    if tokens:
        first = tokens.split("(")[0].split("<")[0].strip()
        name = ""
        for ch in first:
            if ch.isalnum() or ch == "_":
                name += ch
            else:
                break
        if name:
            return name
    return ""


def _extract_func_from_added(line: str) -> str:
    """Extract function name from an added declaration line."""
    stripped = line.lstrip()
    for prefix in _FUNC_PREFIXES:
        if stripped.startswith(prefix):
            rest = stripped[len(prefix):]
            name = ""
            for ch in rest:
                if ch.isalnum() or ch == "_":
                    name += ch
                else:
                    break
            if name:
                return name
    return ""


def _compute_priority(
    added_lines: int,
    removed_lines: int,
    is_hot: bool,
) -> float:
    """Compute priority score clamped to [0.0, 100.0]."""
    score = 25.0
    score += min(35.0, added_lines * 2.5)
    score += min(15.0, removed_lines * 1.0)
    if is_hot:
        score += 25.0
    return min(100.0, round(score, 2))


def select_targets_from_unified_diff(
    diff_text: str,
    *,
    top_k: int = 25,
) -> DiffSelectionReport:
    """Parse a unified diff and select high-priority fuzz targets."""
    if len(diff_text) > _MAX_DIFF_CHARS:
        diff_text = diff_text[:_MAX_DIFF_CHARS]

    current_file: str = ""
    current_func: str = ""
    file_hot: dict[str, bool] = {}
    counts: dict[tuple[str, str], tuple[int, int]] = {}

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            current_func = ""
            if _is_excluded_file(current_file):
                current_file = ""
            elif current_file not in file_hot:
                file_hot[current_file] = _contains_hot_keyword(current_file)
            continue

        if line.startswith("+++"):
            current_file = ""
            current_func = ""
            continue

        if not current_file:
            continue

        if line.startswith("@@"):
            first_space = line.find(" ")
            if first_space != -1:
                context = line[first_space + 1:]
                extracted = _extract_func_from_context(context)
                current_func = extracted if extracted else ""
            else:
                current_func = ""
            continue

        if line.startswith("+") and not line.startswith("+++"):
            added, removed = counts.get((current_file, current_func), (0, 0))
            counts[(current_file, current_func)] = (added + 1, removed)
            if not file_hot.get(current_file, False) and (
                _contains_hot_keyword(current_file)
                or _contains_hot_keyword(current_func)
                or _contains_hot_keyword(line)
            ):
                file_hot[current_file] = True
            if not current_func:
                extracted = _extract_func_from_added(line[1:])
                if extracted:
                    current_func = extracted
            continue

        if line.startswith("-") and not line.startswith("---"):
            added, removed = counts.get((current_file, current_func), (0, 0))
            counts[(current_file, current_func)] = (added, removed + 1)
            continue

    total_added = 0
    total_removed = 0
    for added, removed in counts.values():
        total_added += added
        total_removed += removed

    files_changed = len(set(f for f, _ in counts)) if counts else 0

    targets: list[DiffFuzzTarget] = []
    for (file_path, func_hint), (added, removed) in counts.items():
        is_hot = file_hot.get(file_path, False)
        if not is_hot and (
            _contains_hot_keyword(file_path)
            or _contains_hot_keyword(func_hint)
        ):
            is_hot = True
        targets.append(DiffFuzzTarget(
            file_path=file_path,
            language=_infer_language(file_path),
            function_hint=func_hint,
            added_lines=added,
            removed_lines=removed,
            is_parser_or_security_hot=is_hot,
            priority_score=_compute_priority(added, removed, is_hot),
        ))

    targets.sort(key=lambda t: (-t.priority_score, t.file_path, t.function_hint))

    k = max(1, min(top_k, _MAX_TOP_K))
    selected = targets[:k]

    return DiffSelectionReport(
        files_changed=files_changed,
        total_added_lines=total_added,
        total_removed_lines=total_removed,
        targets=tuple(selected),
    )