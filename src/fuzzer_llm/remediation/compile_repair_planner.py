"""Deterministic Multi-Language Compile Error Repair Planner (Wave P M606).

Parses compiler output from several languages into structured diagnostics and
maps deterministic error patterns to minimal, deduplicated fix recipes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# --- ReDoS guard: hard caps on input size -------------------------------------
_MAX_INPUT_CHARS = 200_000
_MAX_LINES = 4000
_MAX_LINE_LEN = 512

# Anchored, linear-time patterns only (no nested quantifiers).
_PAT_RUST = re.compile(r"^error\[E\d{4}\]")
_PAT_PY_IMPORT = re.compile(r"^(ModuleNotFoundError|ImportError):")
_PAT_PY_SYNTAX = re.compile(r"^(SyntaxError|IndentationError):")
_PAT_CXX_NOTFOUND = re.compile(r"fatal error: '.*' file not found")
_PAT_CXX_UNDECLARED = re.compile(r"use of undeclared identifier")
_PAT_CXX_UNDEF_REF = re.compile(r"undefined reference to")
_PAT_CXX_CONST = re.compile(r"cannot convert 'const uint8_t \*'")
_PAT_GO_UNDEF = re.compile(r"undefined:")
_PAT_GO_UNIMPORT = re.compile(r"imported and not used")
_PAT_SWIFT_SCOPE = re.compile(r"cannot find '.*' in scope")
_PAT_KOTLIN_REF = re.compile(r"Unresolved reference")


@dataclass(frozen=True)
class CompileDiagnostic:
    """A single structured compiler diagnostic."""

    file: str
    line: int
    code: str
    message: str
    language: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "code": self.code,
            "message": self.message,
            "language": self.language,
        }


@dataclass(frozen=True)
class FixStep:
    """A single deterministic repair action."""

    category: str
    action: str
    target: str
    confidence: float

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "action": self.action,
            "target": self.target,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class RepairPlan:
    """A complete repair plan for a compilation failure."""

    language: str
    diagnostics: tuple[CompileDiagnostic, ...]
    steps: tuple[FixStep, ...]
    auto_fixable: bool
    summary: str

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "steps": [s.to_dict() for s in self.steps],
            "auto_fixable": self.auto_fixable,
            "summary": self.summary,
        }


_EMPTY_PLAN = RepairPlan(
    language="unknown",
    diagnostics=(),
    steps=(),
    auto_fixable=False,
    summary="no diagnostics parsed",
)


def _detect_language(compiler_output: str) -> str:
    """Detect language from compiler output, checking specific markers first."""
    for raw_line in compiler_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Rust: error codes or .rs file paths
        if "error[E" in line or ".rs:" in line:
            return "rust"
        # Python: import/syntax errors, tracebacks, or .py file paths
        if (
            "ModuleNotFoundError" in line
            or "ImportError" in line
            or "SyntaxError" in line
            or "IndentationError" in line
            or "Traceback (most recent call last):" in line
            or ".py:" in line
        ):
            return "python"
        # Go: .go file paths
        if ".go:" in line:
            return "go"
        # Swift: .swift file paths
        if ".swift:" in line:
            return "swift"
        # Kotlin: .kt file paths
        if ".kt:" in line:
            return "kotlin"
    return "c_cpp"


def _parse_line(line: str) -> CompileDiagnostic | None:
    """Extract a single structured diagnostic from a raw compiler line."""
    stripped = line.strip()
    if not stripped:
        return None

    # Bare Rust error line without file prefix.
    if stripped.startswith("error[E"):
        code_match = re.match(r"^error\[(E\d{4})\]", stripped)
        code = code_match.group(1) if code_match else ""
        return CompileDiagnostic(
            file="", line=0, code=code, message=stripped, language="rust"
        )

    slash_idx = stripped.find(":")
    if slash_idx == -1:
        return None
    head = stripped[:slash_idx]
    if "." not in head:
        return None

    tail = stripped[slash_idx + 1:]
    dot_idx = tail.find(":")
    if dot_idx == -1:
        return None
    try:
        line_no = int(tail[:dot_idx])
    except ValueError:
        return None

    rest = tail[dot_idx + 1:].strip()
    # Rust diagnostics may have an extra ":col:" segment; skip past it.
    if rest and rest[0].isdigit():
        col_idx = rest.find(":")
        if col_idx != -1:
            rest = rest[col_idx + 1:].strip()

    if rest.startswith("error[E"):
        code_match = re.match(r"^error\[(E\d{4})\]", rest)
        code = code_match.group(1) if code_match else ""
        lang = "rust"
    elif _PAT_PY_IMPORT.search(rest) or _PAT_PY_SYNTAX.search(rest):
        code = rest.split(":", 1)[0].strip()
        lang = "python"
    elif "undefined:" in rest:
        code = ""
        lang = "go"
    elif "cannot find" in rest:
        code = ""
        lang = "swift"
    elif "Unresolved reference" in rest:
        code = ""
        lang = "kotlin"
    elif ".rs:" in stripped:
        lang = "rust"
        code = ""
    elif ".py:" in stripped:
        lang = "python"
        code = ""
    elif ".go:" in stripped:
        lang = "go"
        code = ""
    elif ".swift:" in stripped:
        lang = "swift"
        code = ""
    elif ".kt:" in stripped:
        lang = "kotlin"
        code = ""
    else:
        code = ""
        lang = "c_cpp"

    return CompileDiagnostic(
        file=head, line=line_no, code=code, message=rest, language=lang
    )


def _steps_for(codes: set[str], messages: list[str], language: str) -> tuple[FixStep, ...]:
    """Map deterministic patterns to fix recipes for the given language."""
    joined = "\n".join(messages)
    steps: list[FixStep] = []

    def add(category: str, action: str, target: str, confidence: float) -> None:
        steps.append(FixStep(category, action, target, confidence))

    if language == "c_cpp":
        if any(_PAT_CXX_NOTFOUND.search(m) for m in messages):
            add("include", "add_include_path", "", 0.9)
        if any(m in joined for m in ("use of undeclared identifier",)):
            add("declaration", "add_header_or_extern_c", "", 0.85)
        if any(_PAT_CXX_UNDEF_REF.search(m) for m in messages):
            add("linking", "link_target_library", "", 0.8)
        if any(_PAT_CXX_CONST.search(m) for m in messages):
            add("type", "fix_const_qualifier", "", 0.75)
    elif language == "rust":
        if codes & {"E0432", "E0433"}:
            add("imports", "add_cargo_dep_or_use", "", 0.85)
        if "E0308" in codes:
            add("type", "align_fuzz_slice_type", "", 0.8)
        if "unsafe" in joined:
            add("safety", "remove_unsafe_block", "", 0.7)
    elif language == "go":
        if any(_PAT_GO_UNDEF.search(m) for m in messages):
            add("imports", "add_go_import_or_symbol", "", 0.85)
        if any(_PAT_GO_UNIMPORT.search(m) for m in messages):
            add("imports", "remove_unused_import", "", 0.8)
    elif language == "python":
        if any(_PAT_PY_IMPORT.search(m) for m in messages):
            add("imports", "install_or_adjust_pythonpath", "", 0.85)
        if any(_PAT_PY_SYNTAX.search(m) for m in messages):
            add("syntax", "fix_python_syntax", "", 0.8)
    elif language in ("swift", "kotlin"):
        if any(_PAT_SWIFT_SCOPE.search(m) for m in messages):
            add("imports", "add_module_import", "", 0.8)
        if any(_PAT_KOTLIN_REF.search(m) for m in messages):
            add("imports", "add_module_import", "", 0.8)

    # Deduplicate while preserving order.
    seen: set[tuple] = set()
    unique: list[FixStep] = []
    for step in steps:
        key = (step.category, step.action, step.target)
        if key in seen:
            continue
        seen.add(key)
        unique.append(step)
    return tuple(unique)


def analyze_compiler_output(
    compiler_output: str, language: str | None = None
) -> RepairPlan:
    """Parse compiler output into a structured, auto-fixable repair plan."""
    if not isinstance(compiler_output, str) or not compiler_output:
        return _EMPTY_PLAN
    if len(compiler_output) > _MAX_INPUT_CHARS:
        return _EMPTY_PLAN

    lang = language if language is not None else _detect_language(compiler_output)

    diagnostics: list[CompileDiagnostic] = []
    for raw_line in compiler_output.splitlines():
        if len(raw_line) > _MAX_LINE_LEN:
            continue
        diag = _parse_line(raw_line)
        if diag is not None:
            diagnostics.append(diag)

    # If explicit language was requested, coerce detected languages to it.
    if language is not None:
        diagnostics = [
            CompileDiagnostic(
                d.file, d.line, d.code, d.message, language
            )
            for d in diagnostics
        ]

    if not diagnostics:
        return RepairPlan(
            language=lang,
            diagnostics=(),
            steps=(),
            auto_fixable=False,
            summary="no diagnostics parsed",
        )

    codes = {d.code for d in diagnostics if d.code}
    messages = [d.message for d in diagnostics]
    steps = _steps_for(codes, messages, lang)

    summary = (
        f"{lang}: {len(diagnostics)} diagnostic(s), {len(steps)} fix step(s)"
    )
    return RepairPlan(
        language=lang,
        diagnostics=tuple(diagnostics),
        steps=steps,
        auto_fixable=len(steps) > 0,
        summary=summary,
    )