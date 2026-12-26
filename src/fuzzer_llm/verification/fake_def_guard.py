"""HarnessAgent-inspired static guard against fake target definitions and mocks."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

_MOCK_CALL_NAMES = frozenset({"patch", "MagicMock", "AsyncMock", "Mock", "setattr"})


@dataclass(frozen=True)
class FakeDefFinding:
    rule: str
    severity: str
    message: str
    line: int = 0


@dataclass(frozen=True)
class FakeDefReport:
    clean: bool
    language: str
    target_name: str
    findings: list[FakeDefFinding] = field(default_factory=list)


def _strip_comments(code: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def _is_mock_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Name):
        return node.func.id in _MOCK_CALL_NAMES
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in _MOCK_CALL_NAMES
    return False


def _python_findings(harness_code: str, target_name: str) -> list[FakeDefFinding]:
    findings: list[FakeDefFinding] = []
    try:
        tree = ast.parse(harness_code)
    except SyntaxError:
        return findings

    referenced = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == target_name:
            findings.append(
                FakeDefFinding(
                    rule="shadowed_target_def",
                    severity="error",
                    message=f"Function '{target_name}' shadows target callable",
                    line=node.lineno,
                )
            )
        elif isinstance(node, ast.ClassDef) and node.name == target_name:
            findings.append(
                FakeDefFinding(
                    rule="shadowed_target_def",
                    severity="error",
                    message=f"Class '{target_name}' shadows target callable",
                    line=node.lineno,
                )
            )
        elif isinstance(node, ast.Call) and _is_mock_call(node):
            call_src = ast.unparse(node) if hasattr(ast, "unparse") else ""
            if re.search(rf"\b{re.escape(target_name)}\b", call_src):
                findings.append(
                    FakeDefFinding(
                        rule="mocked_target",
                        severity="error",
                        message=f"Target '{target_name}' appears in mock/patch call",
                        line=node.lineno,
                    )
                )
        elif (isinstance(node, ast.Name) and node.id == target_name) or (
            isinstance(node, ast.Attribute) and node.attr == target_name
        ):
            referenced = True

    if not referenced and not any(f.severity == "error" for f in findings):
        findings.append(
            FakeDefFinding(
                rule="target_not_referenced",
                severity="warning",
                message=f"Target '{target_name}' is never referenced",
                line=0,
            )
        )
    return findings


def _cpp_findings(harness_code: str, target_name: str) -> list[FakeDefFinding]:
    findings: list[FakeDefFinding] = []
    stripped = _strip_comments(harness_code)
    escaped = re.escape(target_name)

    def_pattern = rf"(?m)^\s*(?:static\s+)?[A-Za-z_][\w\s\*]*\b{escaped}\s*\([^;]*\)\s*\{{"
    for match in re.finditer(def_pattern, stripped):
        line = stripped[: match.start()].count("\n") + 1
        findings.append(
            FakeDefFinding(
                rule="shadowed_target_def",
                severity="error",
                message=f"Function definition shadows target '{target_name}'",
                line=line,
            )
        )

    macro_pattern = rf"(?m)^\s*#\s*define\s+{escaped}\b"
    for match in re.finditer(macro_pattern, stripped):
        line = stripped[: match.start()].count("\n") + 1
        findings.append(
            FakeDefFinding(
                rule="macro_shadow_target",
                severity="error",
                message=f"Macro '{target_name}' redefines target",
                line=line,
            )
        )
    return findings


def _rust_go_js_findings(harness_code: str, target_name: str) -> list[FakeDefFinding]:
    findings: list[FakeDefFinding] = []
    stripped = _strip_comments(harness_code)
    escaped = re.escape(target_name)

    patterns = (
        ("shadowed_target_def", rf"(?m)^\s*(?:pub\s+)?fn\s+{escaped}\s*\("),
        ("shadowed_target_def", rf"(?m)^\s*func\s+{escaped}\s*\("),
        ("shadowed_target_def", rf"(?m)^\s*(?:async\s+)?function\s+{escaped}\s*\("),
        ("mocked_target", rf"(?m)\b(?:jest|vi)\.mock\s*\([^)]*\b{escaped}\b"),
    )
    for rule, pattern in patterns:
        for match in re.finditer(pattern, stripped):
            line = stripped[: match.start()].count("\n") + 1
            msg = (
                f"Mock setup references target '{target_name}'"
                if rule == "mocked_target"
                else f"Definition shadows target '{target_name}'"
            )
            findings.append(FakeDefFinding(rule=rule, severity="error", message=msg, line=line))
    return findings


def _kotlin_swift_findings(
    harness_code: str, target_name: str
) -> list[FakeDefFinding]:
    """Detect shadowed function definitions and mock usage in Kotlin/Swift."""
    findings: list[FakeDefFinding] = []
    stripped = _strip_comments(harness_code)
    escaped = re.escape(target_name)

    patterns = (
        (
            "shadowed_target_def",
            rf"(?m)^\s*(?:(?:public|private|internal|override|suspend|inline)\s+)*fun\s+(?:<[^>]+>\s+)?{escaped}\s*\(",
        ),
        (
            "shadowed_target_def",
            rf"(?m)^\s*(?:(?:public|private|fileprivate|internal|open|static|override)\s+)*func\s+{escaped}\s*(?:<[^>]+>)?\s*\(",
        ),
        (
            "mocked_target",
            rf"(?m)\b(?:mockk|spyk|Mockito\.mock)\s*(?:<[^>]*>)?\s*\([^)]*\b{escaped}\b",
        ),
        (
            "mocked_target",
            r"(?m)\b(?:mockk|spyk)\s*<[^>]+>\s*\(",
        ),
    )
    for rule, pattern in patterns:
        for match in re.finditer(pattern, stripped):
            line = stripped[: match.start()].count("\n") + 1
            msg = (
                f"Mock setup references target '{target_name}'"
                if rule == "mocked_target"
                else f"Definition shadows target '{target_name}'"
            )
            findings.append(
                FakeDefFinding(rule=rule, severity="error", message=msg, line=line)
            )
    return findings


def check_fake_definitions(
    language: str,
    harness_code: str,
    target_callable: str,
) -> FakeDefReport:
    """Detect shadowed target defs, mocks/patches of target, or unreferenced target (zero exec)."""
    target_name = target_callable.split(".")[-1].split("::")[-1].strip()
    if not target_name:
        return FakeDefReport(clean=True, language=language, target_name="", findings=[])

    lang = language.strip().lower()
    if lang == "python":
        findings = _python_findings(harness_code, target_name)
    elif lang in {"c", "cpp", "c++", "cc", "h", "hpp"}:
        findings = _cpp_findings(harness_code, target_name)
    elif lang in {"rust", "go", "js", "javascript", "ts", "typescript"}:
        findings = _rust_go_js_findings(harness_code, target_name)
    elif lang in {"kotlin", "swift"}:
        findings = _kotlin_swift_findings(harness_code, target_name)
    else:
        findings = []

    clean = not any(f.severity == "error" for f in findings)
    return FakeDefReport(clean=clean, language=language, target_name=target_name, findings=findings)