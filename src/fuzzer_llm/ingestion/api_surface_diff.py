"""M301 Git Unified-Diff PR Attack-Surface Delta Analyzer.

Pure-stdlib, 100% static/offline module that parses ANY unified ``git diff``
string across C, C++, Rust, Go, Python, and JS/TS to identify newly
added/modified functions, newly introduced dangerous sinks, and prioritized
PR fuzzing targets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

__all__ = [
    "DiffHotspot",
    "PrSurfaceDeltaReport",
    "analyze_unified_diff",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_MAX_LINE_LEN = 4096

_LANGUAGE_BY_EXT: dict[str, str] = {
    "c": "C",
    "h": "C",
    "cpp": "C++",
    "cc": "C++",
    "cxx": "C++",
    "hpp": "C++",
    "hh": "C++",
    "rs": "Rust",
    "go": "Go",
    "py": "Python",
    "js": "JS/TS",
    "jsx": "JS/TS",
    "ts": "JS/TS",
    "tsx": "JS/TS",
    "mjs": "JS/TS",
    "cjs": "JS/TS",
}

_DANGEROUS_SINKS: tuple[str, ...] = (
    "memcpy",
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "scanf",
    "unsafe",
    "transmute",
    "from_raw_parts",
    "eval(",
    "exec(",
    "pickle.loads",
    "subprocess",
    "os.system",
    "yaml.load",
    "dangerouslySetInnerHTML",
)

_CRITICAL_SINKS: frozenset[str] = frozenset(
    {"strcpy", "gets", "transmute", "eval("}
)

_FUNC_DEF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:static\s+)?(?:unsigned\s+|signed\s+)?(?:int|void|char|float|double|long|short|size_t|bool|u8|u16|u32|u64|i8|i16|i32|i64|isize|usize|str|&\s*\w+|\w+)\s+(\w+)\s*\("),
    re.compile(r"^\s*fn\s+(\w+)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\("),
    re.compile(r"^\s*def\s+(\w+)\s*\("),
    re.compile(r"^\s*function\s+(\w+)\s*\("),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\("),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)"),
)

_HUNK_HEADER_RE = re.compile(r"^@@\s*-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s*@@\s*(.*)$")
_DIFF_GIT_RE = re.compile(r"^diff\s+--git\s+a/(\S+)\s+b/(\S+)")
_PLUS_FILE_RE = re.compile(r"^\+\+\+\s+b/(\S+)")
_MINUS_FILE_RE = re.compile(r"^---\s+a/(\S+)")


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class DiffHotspot:
    """A single attack-surface hotspot identified in a unified diff."""

    file_path: str
    language: str
    function_name: str
    added_lines: int
    removed_lines: int
    new_dangerous_sinks: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    recommended_fuzz_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "function_name": self.function_name,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "new_dangerous_sinks": list(self.new_dangerous_sinks),
            "risk_score": self.risk_score,
            "recommended_fuzz_action": self.recommended_fuzz_action,
        }


@dataclass
class PrSurfaceDeltaReport:
    """Aggregated PR attack-surface delta report."""

    files_changed: int
    total_added_lines: int
    total_removed_lines: int
    hotspots: list[DiffHotspot] = field(default_factory=list)
    overall_pr_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "LOW"
    recommended_targets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_changed": self.files_changed,
            "total_added_lines": self.total_added_lines,
            "total_removed_lines": self.total_removed_lines,
            "hotspots": [h.to_dict() for h in self.hotspots],
            "overall_pr_risk": self.overall_pr_risk,
            "recommended_targets": list(self.recommended_targets),
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("## 🔒 PR Security Surface Delta")
        lines.append("")
        lines.append(f"**Overall Risk:** `{self.overall_pr_risk}`")
        lines.append("")
        lines.append(
            f"**Files Changed:** {self.files_changed} | "
            f"**Lines Added:** +{self.total_added_lines} | "
            f"**Lines Removed:** -{self.total_removed_lines}"
        )
        lines.append("")

        if self.hotspots:
            lines.append("### 🎯 Attack-Surface Hotspots")
            lines.append("")
            lines.append("| File | Function | Lang | +Lines | -Lines | Sinks | Risk |")
            lines.append("|------|----------|------|--------|--------|-------|------|")
            for h in self.hotspots:
                sinks = ", ".join(h.new_dangerous_sinks) if h.new_dangerous_sinks else "—"
                lines.append(
                    f"| `{h.file_path}` | `{h.function_name}` | {h.language} "
                    f"| +{h.added_lines} | -{h.removed_lines} | {sinks} | {h.risk_score:.1f} |"
                )
            lines.append("")

        if self.recommended_targets:
            lines.append("### 🧪 Recommended Fuzz Targets (CI)")
            lines.append("")
            for t in self.recommended_targets:
                lines.append(f"- `{t}`")
            lines.append("")

        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _detect_language(path: str) -> str:
    """Detect language from file extension."""
    if "." not in path:
        return "Unknown"
    ext = path.rsplit(".", 1)[-1].lower()
    return _LANGUAGE_BY_EXT.get(ext, "Unknown")


def _extract_function_name(line: str) -> str | None:
    """Try to extract a function name from a source line."""
    for pat in _FUNC_DEF_PATTERNS:
        m = pat.match(line)
        if m:
            return m.group(1)
    return None


def _scan_dangerous_sinks(line: str) -> list[str]:
    """Return list of dangerous sinks found in a single added line."""
    found: list[str] = []
    for sink in _DANGEROUS_SINKS:
        if sink in line:
            found.append(sink)
    return found


def _is_parser_or_auth_function(func_name: str) -> bool:
    """Heuristic: is this a parser/decoder/network/auth function?"""
    keywords = (
        "parse", "decode", "encode", "deserialize", "serialize",
        "read", "write", "recv", "send", "connect", "accept",
        "auth", "login", "token", "session", "verify", "validate",
        "unpack", "unmarshal", "marshal", "from_str", "to_str",
        "json", "xml", "yaml", "protobuf", "msgpack",
    )
    lower = func_name.lower()
    return any(kw in lower for kw in keywords)


def _compute_risk_score(
    added_lines: int,
    removed_lines: int,
    sinks: list[str],
    func_name: str,
) -> float:
    """Compute a 0-100 risk score for a hotspot."""
    score = 0.0

    # Base score from added lines
    score += min(added_lines * 0.5, 20.0)

    # Dangerous sinks
    for sink in sinks:
        if sink in _CRITICAL_SINKS:
            score += 30.0
        else:
            score += 15.0

    # Parser/auth functions get a boost
    if _is_parser_or_auth_function(func_name):
        score += 10.0

    # Net additions (more added than removed)
    if added_lines > removed_lines:
        score += 5.0

    return min(score, 100.0)


def _recommend_fuzz_action(
    language: str,
    func_name: str,
    sinks: list[str],
) -> str:
    """Generate a recommended fuzzing action string."""
    if not sinks and not _is_parser_or_auth_function(func_name):
        return "Standard unit-test coverage"

    if language in ("C", "C++"):
        if any(s in ("memcpy", "strcpy", "strcat", "sprintf", "gets", "scanf") for s in sinks):
            return f"AFL/libFuzzer on `{func_name}` with memory-corruption corpus"
        return f"libFuzzer on `{func_name}` with parser/protocol corpus"

    if language == "Rust":
        if any(s in ("unsafe", "transmute", "from_raw_parts") for s in sinks):
            return f"cargo-fuzz on `{func_name}` targeting unsafe/transmute paths"
        return f"cargo-fuzz on `{func_name}` with input corpus"

    if language == "Go":
        return f"go-fuzz on `{func_name}` with edge-case corpus"

    if language == "Python":
        if any(s in ("eval(", "exec(", "pickle.loads", "subprocess", "os.system") for s in sinks):
            return f"aflpy/atheris on `{func_name}` targeting dynamic-exec sinks"
        return f"atheris on `{func_name}` with structured-input corpus"

    if language == "JS/TS":
        if "dangerouslySetInnerHTML" in sinks:
            return f"jsdom-based fuzz on `{func_name}` targeting DOM-injection"
        return f"js-fuzz on `{func_name}` with malformed-input corpus"

    return f"Generic fuzz on `{func_name}`"


def _determine_overall_risk(hotspots: list[DiffHotspot]) -> Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
    """Determine overall PR risk level from hotspots."""
    all_sinks: list[str] = []
    for h in hotspots:
        all_sinks.extend(h.new_dangerous_sinks)

    # CRITICAL: >=2 dangerous sinks OR any critical sink
    if len(all_sinks) >= 2 or any(s in _CRITICAL_SINKS for s in all_sinks):
        return "CRITICAL"

    # HIGH: any dangerous sink added
    if all_sinks:
        return "HIGH"

    # MEDIUM: code added without sinks
    if any(h.added_lines > 0 for h in hotspots):
        return "MEDIUM"

    return "LOW"


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def analyze_unified_diff(diff_text: str) -> PrSurfaceDeltaReport:
    """Parse a unified ``git diff`` string and produce a PR surface-delta report.

    Never crashes on empty, binary, or truncated diffs.
    """
    if not diff_text or not diff_text.strip():
        return PrSurfaceDeltaReport(
            files_changed=0,
            total_added_lines=0,
            total_removed_lines=0,
            hotspots=[],
            overall_pr_risk="LOW",
            recommended_targets=[],
        )

    lines = diff_text.splitlines()
    hotspots: list[DiffHotspot] = []
    changed_files: set[str] = set()
    total_added = 0
    total_removed = 0

    # State for current file/hunk
    current_file: str | None = None
    current_lang: str = "Unknown"
    current_func: str | None = None
    hunk_func_ctx: str | None = None
    added_in_func = 0
    removed_in_func = 0
    sinks_in_func: list[str] = []
    in_hunk = False

    def _flush_hotspot() -> None:
        nonlocal added_in_func, removed_in_func, sinks_in_func, current_func, hunk_func_ctx
        if current_file is None:
            added_in_func = 0
            removed_in_func = 0
            sinks_in_func = []
            current_func = None
            hunk_func_ctx = None
            return
        func_name = current_func or hunk_func_ctx or "<module>"
        if added_in_func == 0 and removed_in_func == 0 and not sinks_in_func:
            added_in_func = 0
            removed_in_func = 0
            sinks_in_func = []
            current_func = None
            hunk_func_ctx = None
            return
        score = _compute_risk_score(added_in_func, removed_in_func, sinks_in_func, func_name)
        action = _recommend_fuzz_action(current_lang, func_name, sinks_in_func)
        hotspots.append(
            DiffHotspot(
                file_path=current_file,
                language=current_lang,
                function_name=func_name,
                added_lines=added_in_func,
                removed_lines=removed_in_func,
                new_dangerous_sinks=list(sinks_in_func),
                risk_score=score,
                recommended_fuzz_action=action,
            )
        )
        added_in_func = 0
        removed_in_func = 0
        sinks_in_func = []
        current_func = None
        hunk_func_ctx = None

    for raw_line in lines:
        # Cap line length to prevent ReDoS / memory blowup
        line = raw_line[:_MAX_LINE_LEN]

        # New file header
        m = _DIFF_GIT_RE.match(line)
        if m:
            _flush_hotspot()
            current_file = m.group(2)
            current_lang = _detect_language(current_file)
            changed_files.add(current_file)
            in_hunk = False
            continue

        # +++ b/path (fallback file detection)
        m = _PLUS_FILE_RE.match(line)
        if m:
            _flush_hotspot()
            current_file = m.group(1)
            current_lang = _detect_language(current_file)
            changed_files.add(current_file)
            in_hunk = False
            continue

        # --- a/path (ignore, just track)
        if _MINUS_FILE_RE.match(line):
            continue

        # Binary file marker
        if line.startswith("Binary files") or line.startswith("GIT binary patch"):
            _flush_hotspot()
            in_hunk = False
            continue

        # Hunk header
        m = _HUNK_HEADER_RE.match(line)
        if m:
            _flush_hotspot()
            in_hunk = True
            hunk_ctx = m.group(1).strip()
            # Try to extract function context from hunk header
            if hunk_ctx:
                hunk_func_ctx = _extract_function_name(hunk_ctx)
            continue

        # Added line
        if line.startswith("+") and not line.startswith("+++"):
            content = line[1:]
            total_added += 1
            if in_hunk:
                added_in_func += 1
                # Check for function definition on this added line
                func_name = _extract_function_name(content)
                if func_name:
                    _flush_hotspot()
                    current_func = func_name
                # Scan for dangerous sinks
                found = _scan_dangerous_sinks(content)
                if found:
                    sinks_in_func.extend(found)
            continue

        # Removed line
        if line.startswith("-") and not line.startswith("---"):
            total_removed += 1
            if in_hunk:
                removed_in_func += 1
            continue

        # Context line (starts with space)
        if line.startswith(" "):
            if in_hunk:
                # Check for function definition on context lines too
                content = line[1:]
                func_name = _extract_function_name(content)
                if func_name:
                    _flush_hotspot()
                    current_func = func_name
            continue

        # Any other line (e.g., "index", "new file mode", etc.)
        # If we hit a non-diff line, flush
        if in_hunk and not line.startswith((" ", "+", "-", "@")):
            _flush_hotspot()
            in_hunk = False

    # Flush any remaining hotspot
    _flush_hotspot()

    # Sort hotspots descending by risk_score
    hotspots.sort(key=lambda h: h.risk_score, reverse=True)

    # Determine overall risk
    overall_risk = _determine_overall_risk(hotspots)

    # Build recommended targets (top hotspots)
    recommended_targets: list[str] = []
    for h in hotspots:
        target = f"{h.file_path}::{h.function_name}"
        if target not in recommended_targets:
            recommended_targets.append(target)
        if len(recommended_targets) >= 10:
            break

    return PrSurfaceDeltaReport(
        files_changed=len(changed_files),
        total_added_lines=total_added,
        total_removed_lines=total_removed,
        hotspots=hotspots,
        overall_pr_risk=overall_risk,
        recommended_targets=recommended_targets,
    )
