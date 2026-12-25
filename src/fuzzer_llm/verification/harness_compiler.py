"""Multi-language fuzz harness compiler and structured diagnostic extractor.

This module compiles and syntax-checks generated fuzz harnesses across C, C++,
Python, Rust, Go, and JavaScript/TypeScript. It extracts structured, line-numbered
compiler diagnostics with deterministic repair hints so that an LLM repair loop
receives exact surgical feedback instead of raw stderr soup.

Security contract
------------------
* ``compile_harness`` NEVER executes the compiled target binary.
* ``smoke_run_compiled_binary`` MUST raise :class:`PermissionError` unless
  ``dangerously_execute_created_code=True`` and runs strictly inside a zero-network
  ``bwrap`` sandbox.

The module is pure standard library and has no third-party dependencies.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

CompilerLanguage = Literal["c", "cpp", "python", "rust", "go", "javascript"]
Severity = Literal["error", "warning", "note"]


@dataclass(frozen=True)
class CompilerDiagnostic:
    """A single structured compiler diagnostic with a repair hint."""

    file: str
    line: int
    column: int
    severity: Severity
    message: str
    fix_hint: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation of the diagnostic."""

        return asdict(self)


@dataclass
class CompileResult:
    """The result of compiling or syntax-checking a harness."""

    language: CompilerLanguage
    source_path: str
    output_binary: str | None
    success: bool
    compiler: str
    command: list[str]
    exit_code: int
    elapsed_secs: float
    diagnostics: list[CompilerDiagnostic] = field(default_factory=list)
    raw_stderr: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation of the result."""

        data = asdict(self)
        data["diagnostics"] = [diag.to_dict() for diag in self.diagnostics]
        return data

    def to_markdown(self) -> str:
        """Return a human-readable Markdown summary of the result."""

        status = "PASS" if self.success else "FAIL"
        lines: list[str] = [
            f"# Compile result: `{status}`",
            "",
            f"- **Language:** `{self.language}`",
            f"- **Source:** `{self.source_path}`",
            f"- **Compiler:** `{self.compiler}`",
            f"- **Exit code:** `{self.exit_code}`",
            f"- **Elapsed:** `{self.elapsed_secs:.3f}s`",
        ]
        if self.output_binary:
            lines.append(f"- **Output:** `{self.output_binary}`")
        lines.append("")

        if self.diagnostics:
            lines.append("## Diagnostics")
            lines.append("")
            lines.append("| Severity | Location | Message | Fix hint |")
            lines.append("| --- | --- | --- | --- |")
            for diag in self.diagnostics:
                location = f"{diag.file}:{diag.line}:{diag.column}"
                message = diag.message.replace("|", "\\|")
                hint = diag.fix_hint.replace("|", "\\|")
                lines.append(f"| {diag.severity} | `{location}` | {message} | {hint} |")
            lines.append("")

        if self.raw_stderr:
            lines.append("## Raw stderr")
            lines.append("")
            lines.append("```text")
            lines.append(self.raw_stderr.rstrip())
            lines.append("```")
            lines.append("")

        return "\n".join(lines)

    @property
    def repair_prompt_snippet(self) -> str:
        """Return a concise structured summary ready for an LLM repair prompt."""

        if self.success:
            return (
                f"Compilation of `{self.source_path}` ({self.language}) succeeded. "
                "No repair needed."
            )

        if not self.diagnostics:
            return (
                f"Compilation of `{self.source_path}` ({self.language}) failed with "
                f"exit code {self.exit_code}. No structured diagnostics were parsed. "
                f"Raw stderr:\n```\n{self.raw_stderr.strip()}\n```"
            )

        lines = [
            f"Fix the following {len(self.diagnostics)} diagnostic(s) in "
            f"`{self.source_path}` ({self.language}):"
        ]
        for idx, diag in enumerate(self.diagnostics, start=1):
            lines.append(
                f"{idx}. [{diag.severity}] {diag.file}:{diag.line}:{diag.column}: "
                f"{diag.message}"
            )
            if diag.fix_hint:
                lines.append(f"   - Fix hint: {diag.fix_hint}")
        return "\n".join(lines)


_C_FIX_HINTS: list[tuple[str, str]] = [
    ("size_t", "Add #include <stddef.h>"),
    ("uint8_t", "Add #include <stdint.h>"),
    ("uint16_t", "Add #include <stdint.h>"),
    ("uint32_t", "Add #include <stdint.h>"),
    ("uint64_t", "Add #include <stdint.h>"),
    ("int32_t", "Add #include <stdint.h>"),
    ("memcpy", "Add #include <string.h>"),
    ("memset", "Add #include <string.h>"),
    ("memcmp", "Add #include <string.h>"),
    ("strlen", "Add #include <string.h>"),
    ("strcmp", "Add #include <string.h>"),
    ("malloc", "Add #include <stdlib.h>"),
    ("calloc", "Add #include <stdlib.h>"),
    ("realloc", "Add #include <stdlib.h>"),
    ("free", "Add #include <stdlib.h>"),
    ("abort", "Add #include <stdlib.h>"),
    ("llvmfuzzertestoneinput",
     'Define extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)'),
]

_RUST_FIX_HINTS: list[tuple[str, str]] = [
    ("cannot find value", "Check missing Rust import or variable binding"),
    ("unresolved import", "Check missing Rust import or variable binding"),
    ("cannot find function", "Check missing Rust import or function definition"),
    ("cannot find type", "Check missing Rust import or type definition"),
    ("use of undeclared identifier", "Check missing Rust import or variable binding"),
    ("no method named", "Check the receiver type or add the required trait import"),
    ("the trait bound", "Ensure the required trait is in scope (e.g. `use std::...`), "
     "or check the generic constraint"),
    ("mismatched types", "Check the expected vs. actual types at this location"),
    ("unused import", "Remove the unused import or prefix it with `use ...;`"),
]


def _infer_fix_hint(language: CompilerLanguage, message: str) -> str:
    """Infer a deterministic repair hint from a compiler diagnostic message.

    Uses case-insensitive substring matching so that both modern clang 18+ and
    gcc diagnostic wordings are covered.
    """

    lowered = message.lower()

    if language in ("c", "cpp"):
        for needle, hint in _C_FIX_HINTS:
            if needle.lower() in lowered:
                return hint
        return "Inspect the diagnostic above and fix the reported issue."

    if language == "rust":
        for needle, hint in _RUST_FIX_HINTS:
            if needle.lower() in lowered:
                return hint
        return "Inspect the diagnostic above and fix the reported issue."

    return "Inspect the diagnostic above and fix the reported issue."


_CLANG_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<severity>error|warning|note):\s+(?P<message>.+?)\s*$",
    re.MULTILINE,
)

_RUST_RE = re.compile(
    r"^(?P<severity>error|warning|note)(?:\[(?P<code>[A-Z0-9]+)\])?:\s+"
    r"(?P<message>.+?)\s*-->\s+(?P<file>.+?):(?P<line>\d+)(?::(?P<col>\d+))?",
    re.MULTILINE,
)

_PY_FILE_RE = re.compile(r'File "(?P<file>.+?)", line (?P<line>\d+)')
_PY_ERRNO_RE = re.compile(r"^(\d+):(?P<message>.+?)\s*$", re.MULTILINE)


def _severity_from_text(text: str) -> Severity:
    lowered = text.strip().lower()
    if lowered.startswith("error"):
        return "error"
    if lowered.startswith("warning"):
        return "warning"
    return "note"


def parse_compiler_diagnostics(
    stderr: str, language: CompilerLanguage
) -> list[CompilerDiagnostic]:
    """Parse compiler stderr into structured :class:`CompilerDiagnostic` objects.

    Supports clang/gcc, rustc, go, python, and JS/node diagnostic formats.
    """

    if not stderr.strip():
        return []

    diagnostics: list[CompilerDiagnostic] = []
    seen: set[tuple[str, int, int, str]] = set()

    def _add(
        file: str, line: int, column: int, severity: Severity, message: str
    ) -> None:
        key = (file, line, column, message)
        if key in seen:
            return
        seen.add(key)
        diagnostics.append(
            CompilerDiagnostic(
                file=file,
                line=line,
                column=column,
                severity=severity,
                message=message,
                fix_hint=_infer_fix_hint(language, message),
            )
        )

    if language == "rust":
        for match in _RUST_RE.finditer(stderr):
            file = match.group("file").strip()
            line = int(match.group("line"))
            column = int(match.group("col")) if match.group("col") else 1
            severity = _severity_from_text(match.group("severity"))
            message = match.group("message").strip()
            _add(file, line, column, severity, message)
        if diagnostics:
            return diagnostics

    if language in ("c", "cpp", "go"):
        for match in _CLANG_RE.finditer(stderr):
            file = match.group("file").strip()
            line = int(match.group("line"))
            column = int(match.group("col"))
            severity = _severity_from_text(match.group("severity"))
            message = match.group("message").strip()
            _add(file, line, column, severity, message)
        if diagnostics:
            return diagnostics

    if language in ("python", "javascript"):
        diagnostics = _parse_python_diagnostics(stderr)
        if diagnostics:
            return diagnostics

    return diagnostics


def _parse_python_diagnostics(stderr: str) -> list[CompilerDiagnostic]:
    lines = stderr.splitlines()
    diagnostics: list[CompilerDiagnostic] = []
    seen: set[tuple[str, int, str]] = set()

    file_line = 0
    file_path = "<unknown>"
    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()

        file_match = _PY_FILE_RE.search(line)
        if file_match:
            file_path = file_match.group("file")
            file_line = int(file_match.group("line"))
            continue

        if stripped.startswith("SyntaxError"):
            message = stripped
            code_offset = stripped.find(":")
            if code_offset != -1:
                message = stripped[code_offset + 1 :].strip()
            col = 1
            col_match = re.search(r"line (\d+)", line)
            if col_match:
                col = int(col_match.group(1))
            key = (file_path, file_line, message)
            if key not in seen:
                seen.add(key)
                diagnostics.append(
                    CompilerDiagnostic(
                        file=file_path,
                        line=file_line or 1,
                        column=col,
                        severity="error",
                        message=message,
                        fix_hint="Inspect the syntax error above and fix the reported issue.",
                    )
                )
            continue

        errno_match = _PY_ERRNO_RE.match(stripped)
        if errno_match and file_line:
            message = errno_match.group("message").strip()
            key = (file_path, file_line, message)
            if key not in seen:
                seen.add(key)
                diagnostics.append(
                    CompilerDiagnostic(
                        file=file_path,
                        line=file_line,
                        column=1,
                        severity="error",
                        message=message,
                        fix_hint="Inspect the error above and fix the reported issue.",
                    )
                )

    return diagnostics


def _compiler_for(language: CompilerLanguage) -> str:
    if language == "c":
        return "clang"
    if language == "cpp":
        return "clang++"
    if language == "rust":
        return "rustc"
    if language == "go":
        return "go"
    if language == "python":
        return sys.executable or "python3"
    if language == "javascript":
        return "node"
    raise AssertionError(f"Unsupported language: {language!r}")


def _required_binary(language: CompilerLanguage) -> str:
    if language == "python":
        return sys.executable or "python3"
    if language == "javascript":
        return "node"
    if language == "go":
        return "go"
    if language == "rust":
        return "rustc"
    if language in ("c", "cpp"):
        return "clang" if language == "c" else "clang++"
    raise AssertionError(f"Unsupported language: {language!r}")


def _default_sanitizers(sanitizers: tuple[str, ...]) -> tuple[str, ...]:
    return sanitizers if sanitizers else ("fuzzer", "address")


def _run_command(
    command: list[str], timeout_secs: float, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
        cwd=str(cwd) if cwd else None,
        check=False,
    )


def compile_harness(
    source_path: Path,
    language: CompilerLanguage,
    *,
    out_dir: Path | None = None,
    sanitizers: tuple[str, ...] = ("fuzzer", "address"),
    extra_sources: list[Path] | None = None,
    include_dirs: list[Path] | None = None,
    timeout_secs: float = 30.0,
) -> CompileResult:
    """Compile or syntax-check a fuzz harness.

    This function NEVER executes the compiled target binary. If the required
    compiler binary is missing, a :class:`CompileResult` with ``success=False``
    is returned instead of raising.
    """

    source_path = Path(source_path)
    start = time.perf_counter()
    compiler = _compiler_for(language)

    try:
        if language == "python":
            return _compile_python(source_path, compiler, timeout_secs)
        if language == "javascript":
            return _compile_javascript(source_path, timeout_secs)
        if language == "go":
            return _compile_go(source_path, timeout_secs)
        if language == "rust":
            return _compile_rust(source_path, out_dir, timeout_secs)
        if language in ("c", "cpp"):
            return _compile_c(
                source_path,
                out_dir,
                _default_sanitizers(sanitizers),
                extra_sources,
                include_dirs,
                timeout_secs,
            )
    except FileNotFoundError:
        return CompileResult(
            language=language,
            source_path=str(source_path),
            output_binary=None,
            success=False,
            compiler=compiler,
            command=[],
            exit_code=-1,
            elapsed_secs=time.perf_counter() - start,
            diagnostics=[],
            raw_stderr=(
                f"Required compiler '{_required_binary(language)}' not found on PATH."
            ),
        )
    except subprocess.TimeoutExpired as exc:
        raw_stderr = (
            exc.stderr.decode(errors="replace")
            if isinstance(exc.stderr, bytes)
            else str(exc)
        )
        return CompileResult(
            language=language,
            source_path=str(source_path),
            output_binary=None,
            success=False,
            compiler=compiler,
            command=[],
            exit_code=-1,
            elapsed_secs=time.perf_counter() - start,
            diagnostics=[],
            raw_stderr=f"Compilation timed out after {timeout_secs:.1f}s.\n{raw_stderr}",
        )

    return CompileResult(
        language=language,
        source_path=str(source_path),
        output_binary=None,
        success=False,
        compiler=compiler,
        command=[],
        exit_code=-1,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=[],
        raw_stderr="Unsupported language.",
    )


def _compile_python(
    source_path: Path, compiler: str, timeout_secs: float
) -> CompileResult:
    start = time.perf_counter()
    script = (
        "import ast, py_compile, sys; "
        "p = sys.argv[1]; "
        "ast.parse(open(p, encoding='utf-8').read()); "
        "py_compile.compile(p, doraise=True)"
    )
    command = [compiler, "-c", script, str(source_path)]
    proc = _run_command(command, timeout_secs)
    raw_stderr = proc.stderr or ""
    diagnostics = parse_compiler_diagnostics(raw_stderr, "python")
    return CompileResult(
        language="python",
        source_path=str(source_path),
        output_binary=None,
        success=proc.returncode == 0 and not diagnostics,
        compiler=compiler,
        command=command,
        exit_code=proc.returncode,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=diagnostics,
        raw_stderr=raw_stderr,
    )


def _compile_javascript(source_path: Path, timeout_secs: float) -> CompileResult:
    start = time.perf_counter()
    binary = _required_binary("javascript")
    compiler = _compiler_for("javascript")
    command = [binary, "--check", str(source_path)]
    proc = _run_command(command, timeout_secs)
    raw_stderr = proc.stderr or ""
    diagnostics = parse_compiler_diagnostics(raw_stderr, "javascript")
    return CompileResult(
        language="javascript",
        source_path=str(source_path),
        output_binary=None,
        success=proc.returncode == 0 and not diagnostics,
        compiler=compiler,
        command=command,
        exit_code=proc.returncode,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=diagnostics,
        raw_stderr=raw_stderr,
    )


def _compile_go(source_path: Path, timeout_secs: float) -> CompileResult:
    start = time.perf_counter()
    compiler = _compiler_for("go")
    command = ["gofmt", "-e", str(source_path)]
    proc = _run_command(command, timeout_secs)
    raw_stderr = proc.stderr or proc.stdout or ""
    diagnostics = parse_compiler_diagnostics(raw_stderr, "go")
    return CompileResult(
        language="go",
        source_path=str(source_path),
        output_binary=None,
        success=proc.returncode == 0 and not diagnostics,
        compiler=compiler,
        command=command,
        exit_code=proc.returncode,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=diagnostics,
        raw_stderr=raw_stderr,
    )


def _compile_rust(
    source_path: Path, out_dir: Path | None, timeout_secs: float
) -> CompileResult:
    start = time.perf_counter()
    binary = _required_binary("rust")
    compiler = _compiler_for("rust")
    out = Path(out_dir) if out_dir else source_path.parent
    out.mkdir(parents=True, exist_ok=True)
    command = [
        binary,
        "--crate-type",
        "lib",
        "--emit=metadata",
        "--out-dir",
        str(out),
        str(source_path),
    ]
    proc = _run_command(command, timeout_secs)
    raw_stderr = proc.stderr or ""
    diagnostics = parse_compiler_diagnostics(raw_stderr, "rust")
    success = proc.returncode == 0 and not diagnostics
    output_binary = str(source_path.with_suffix(".rlib")) if success else None
    return CompileResult(
        language="rust",
        source_path=str(source_path),
        output_binary=output_binary,
        success=success,
        compiler=compiler,
        command=command,
        exit_code=proc.returncode,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=diagnostics,
        raw_stderr=raw_stderr,
    )


def _compile_c(
    source_path: Path,
    out_dir: Path | None,
    sanitizers: tuple[str, ...],
    extra_sources: list[Path] | None,
    include_dirs: list[Path] | None,
    timeout_secs: float,
) -> CompileResult:
    start = time.perf_counter()
    language: CompilerLanguage = "cpp" if source_path.suffix == ".cpp" else "c"
    binary = _required_binary(language)
    compiler = _compiler_for(language)
    out = Path(out_dir) if out_dir else source_path.parent
    out.mkdir(parents=True, exist_ok=True)
    stem = source_path.stem
    output_binary = str(out / f"{stem}_fuzz")

    command = [
        binary,
        "-g",
        "-O1",
        "-fsanitize=" + ",".join(sanitizers),
        "-fno-omit-frame-pointer",
    ]
    if language == "cpp":
        command.insert(1, "-std=c++17")

    command.extend(["-o", output_binary])

    for extra in extra_sources or []:
        command.append(str(extra))
    for inc in include_dirs or []:
        command.extend(["-I", str(inc)])

    command.append(str(source_path))

    proc = _run_command(command, timeout_secs)
    raw_stderr = proc.stderr or ""
    diagnostics = parse_compiler_diagnostics(raw_stderr, language)
    success = proc.returncode == 0 and not diagnostics
    return CompileResult(
        language=language,
        source_path=str(source_path),
        output_binary=output_binary if success else None,
        success=success,
        compiler=compiler,
        command=command,
        exit_code=proc.returncode,
        elapsed_secs=time.perf_counter() - start,
        diagnostics=diagnostics,
        raw_stderr=raw_stderr,
    )


def smoke_run_compiled_binary(
    binary_path: Path,
    *,
    work_dir: Path,
    runs: int = 5,
    timeout_secs: float = 10.0,
    dangerously_execute_created_code: bool = False,
) -> dict[str, Any]:
    """Smoke-test a compiled binary inside a zero-network ``bwrap`` sandbox.

    Raises :class:`PermissionError` unless ``dangerously_execute_created_code``
    is ``True``. The binary is never allowed network access and runs with all
    capabilities dropped.
    """

    if not dangerously_execute_created_code:
        raise PermissionError(
            "Executing created code is disabled. Pass "
            "dangerously_execute_created_code=True to enable smoke runs."
        )

    binary_path = Path(binary_path)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    name = binary_path.name
    bwrap = shutil.which("bwrap") or "bwrap"
    command = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        str(work_dir),
        "/work",
        "--tmpfs",
        "/tmp",
        "--chdir",
        "/work",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        "--ro-bind",
        str(binary_path.resolve()),
        f"/work/{name}",
        "--",
        f"/work/{name}",
        f"-runs={runs}",
    ]

    start = time.perf_counter()
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            cwd=str(work_dir),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stderr = (
            exc.stderr.decode(errors="replace")
            if isinstance(exc.stderr, bytes)
            else str(exc)
        )
        return {
            "exit_code": -1,
            "crashed": False,
            "stderr_tail": stderr,
            "elapsed_secs": time.perf_counter() - start,
        }
    except FileNotFoundError:
        return {
            "exit_code": -1,
            "crashed": False,
            "stderr_tail": "bwrap not found on PATH; sandbox unavailable.",
            "elapsed_secs": time.perf_counter() - start,
        }

    elapsed = time.perf_counter() - start
    stderr = proc.stderr or ""
    tail = "\n".join(stderr.splitlines()[-20:]) if stderr else ""
    crashed = proc.returncode not in (0, -15)
    return {
        "exit_code": proc.returncode,
        "crashed": crashed,
        "stderr_tail": tail,
        "elapsed_secs": elapsed,
    }
