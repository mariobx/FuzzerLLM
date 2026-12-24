from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LifecycleFinding:
    rule: str
    severity: str
    message: str
    line: int = 0


@dataclass(frozen=True)
class LifecycleReport:
    clean: bool
    language: str
    findings: list[LifecycleFinding] = field(default_factory=list)


_ALLOC_RE = re.compile(r"\b(malloc|calloc|strdup|cJSON_Parse)\s*\(")
_FREE_RE = re.compile(r"\b(free|cJSON_Delete)\s*\(")
_NULL_HANDLE_RE = re.compile(
    r"\b\w+(?:Parse|Decode|Print|Read|Write|Process)\s*\(\s*(?:NULL|nullptr)\b"
)
_PY_NULL_HANDLE_RE = re.compile(r"\b\w+(?:parse|decode|read|write)\s*\(\s*None\b")
_PY_OPEN_RE = re.compile(r"\bopen\s*\(")
_PY_WITH_RE = re.compile(r"\bwith\s+")
_PY_CLOSE_RE = re.compile(r"\bclose\s*\(")


def _line_number(code: str, match: re.Match[str]) -> int:
    return code.count("\n", 0, match.start()) + 1


def _check_cpp(harness_code: str) -> list[LifecycleFinding]:
    findings: list[LifecycleFinding] = []
    alloc_matches = list(_ALLOC_RE.finditer(harness_code))
    free_matches = list(_FREE_RE.finditer(harness_code))

    if alloc_matches and not free_matches:
        for match in alloc_matches:
            findings.append(
                LifecycleFinding(
                    rule="missing_cleanup",
                    severity="warning",
                    message=f"Allocation at line {_line_number(harness_code, match)} has no matching free",
                    line=_line_number(harness_code, match),
                )
            )

    for match in _NULL_HANDLE_RE.finditer(harness_code):
        findings.append(
            LifecycleFinding(
                rule="null_handle_arg",
                severity="warning",
                message=f"NULL handle passed to {match.group(0).split('(')[0]} at line {_line_number(harness_code, match)}",
                line=_line_number(harness_code, match),
            )
        )

    return findings


def _check_python(harness_code: str) -> list[LifecycleFinding]:
    findings: list[LifecycleFinding] = []
    lines = harness_code.splitlines()

    for match in _PY_OPEN_RE.finditer(harness_code):
        line_no = _line_number(harness_code, match)
        line_text = lines[line_no - 1] if line_no - 1 < len(lines) else ""
        if _PY_WITH_RE.search(line_text):
            continue
        if not any(_PY_CLOSE_RE.search(line) for line in lines[line_no:]):
            findings.append(
                LifecycleFinding(
                    rule="missing_cleanup",
                    severity="warning",
                    message=f"File opened at line {line_no} without close()",
                    line=line_no,
                )
            )

    for match in _PY_NULL_HANDLE_RE.finditer(harness_code):
        findings.append(
            LifecycleFinding(
                rule="null_handle_arg",
                severity="warning",
                message=f"None passed to {match.group(0).split('(')[0]} at line {_line_number(harness_code, match)}",
                line=_line_number(harness_code, match),
            )
        )

    return findings


def check_lifecycle_hygiene(language: str, harness_code: str) -> LifecycleReport:
    """Static zero-exec check for C/C++ alloc/free balance, NULL handle calls, and Python open/close hygiene."""
    normalized = language.strip().lower()
    findings: list[LifecycleFinding] = []

    if normalized in {"c", "cpp", "c++", "c/c++"}:
        findings = _check_cpp(harness_code)
    elif normalized == "python":
        findings = _check_python(harness_code)

    return LifecycleReport(
        clean=len(findings) == 0,
        language=language,
        findings=findings,
    )
