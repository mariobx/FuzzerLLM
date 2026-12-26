"""Wave L M575: Type-Aware Structured Fuzz Driver Linter & Repair Hints."""

from __future__ import annotations

from dataclasses import dataclass

_MAX_LEN = 200_000


@dataclass
class HarnessIssue:
    """A single lint issue found in a fuzz harness."""

    code: str
    severity: str  # "error" | "warning" | "info"
    message: str
    hint: str
    line: int = 1

    def to_dict(self) -> dict:
        """Return a dictionary representation of this issue."""
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "hint": self.hint,
            "line": self.line,
        }


def _normalize_language(language: str) -> str:
    """Normalize the language string to a canonical form."""
    lang = language.strip().lower()
    if lang in ("c", "cpp", "c++"):
        return "cpp"
    if lang == "rust":
        return "rust"
    if lang in ("python", "py"):
        return "python"
    if lang == "go":
        return "go"
    return lang


def _lint_cpp(source: str) -> list[HarnessIssue]:
    """Lint a C/C++ fuzz harness source."""
    issues: list[HarnessIssue] = []

    # Check entrypoint
    if "LLVMFuzzerTestOneInput" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_ENTRYPOINT",
                severity="error",
                message="Missing LLVMFuzzerTestOneInput entrypoint",
                hint="Add a function: int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
                line=1,
            )
        )

    has_fdp = "FuzzedDataProvider" in source
    is_cpp_variant = True  # called only for cpp/c++/c

    # Warn if FuzzedDataProvider not used (only for cpp/c++)
    if is_cpp_variant and not has_fdp:
        issues.append(
            HarnessIssue(
                code="MISSING_FDP",
                severity="warning",
                message="FuzzedDataProvider is not used",
                hint="Consider using FuzzedDataProvider to safely consume fuzz bytes",
                line=1,
            )
        )

    # Warn if FDP included but no Consume method called
    if has_fdp:
        consume_methods = (
            "ConsumeIntegral",
            "ConsumeBytes",
            "ConsumeRemainingBytes",
            "ConsumeRandomLengthString",
            "ConsumeBool",
        )
        if not any(m in source for m in consume_methods):
            issues.append(
                HarnessIssue(
                    code="UNUSED_FDP_CONSUMER",
                    severity="warning",
                    message="FuzzedDataProvider is mentioned but no Consume method is called",
                    hint="Call one of: ConsumeIntegral, ConsumeBytes, ConsumeRemainingBytes, ConsumeRandomLengthString, ConsumeBool",
                    line=1,
                )
            )

    # Warn if no size guard present
    size_indicators = (
        "size <",
        "size ==",
        "size >",
        "size <=",
        "size >=",
        "FuzzedDataProvider",
    )
    if not any(ind in source for ind in size_indicators):
        issues.append(
            HarnessIssue(
                code="MISSING_SIZE_GUARD",
                severity="warning",
                message="No size guard found for input data",
                hint="Add a check like 'if (size < N) return 0;' or use FuzzedDataProvider",
                line=1,
            )
        )

    # Error on raw dangerous calls
    dangerous = ("system(", "popen(", "execve(")
    for d in dangerous:
        if d in source:
            issues.append(
                HarnessIssue(
                    code="RAW_DANGEROUS_CALL",
                    severity="error",
                    message=f"Dangerous call detected: {d}",
                    hint="Remove calls to system/popen/execve from fuzz harnesses",
                    line=1,
                )
            )

    return issues


def _lint_rust(source: str) -> list[HarnessIssue]:
    """Lint a Rust fuzz harness source."""
    issues: list[HarnessIssue] = []

    # Check entrypoint
    if "fuzz_target!" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_ENTRYPOINT",
                severity="error",
                message="Missing fuzz_target! macro invocation",
                hint="Add: fuzz_target!(|data: &[u8]| { ... });",
                line=1,
            )
        )

    # Error on unsafe blocks
    if "unsafe {" in source or "unsafe{" in source:
        issues.append(
            HarnessIssue(
                code="UNSAFE_BLOCK_IN_HARNESS",
                severity="error",
                message="Unsafe block found in fuzz harness",
                hint="Remove unsafe blocks; use safe abstractions instead",
                line=1,
            )
        )

    # Warning on panicking unwrap/expect
    if ".unwrap()" in source or ".expect(" in source:
        issues.append(
            HarnessIssue(
                code="PANICKING_UNWRAP",
                severity="warning",
                message="Panicking unwrap or expect call found",
                hint="Use early return or ? operator instead of unwrap/expect to avoid false-positive crashes",
                line=1,
            )
        )

    # Info if no Arbitrary usage
    if "Arbitrary" not in source and "arbitrary::" not in source:
        issues.append(
            HarnessIssue(
                code="PREFER_ARBITRARY",
                severity="info",
                message="No Arbitrary derive or arbitrary:: usage detected",
                hint="Consider using the arbitrary crate for structured input generation",
                line=1,
            )
        )

    return issues


def _lint_python(source: str) -> list[HarnessIssue]:
    """Lint a Python fuzz harness source."""
    issues: list[HarnessIssue] = []

    # Check entrypoint
    if "TestOneInput" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_ENTRYPOINT",
                severity="error",
                message="Missing TestOneInput entrypoint",
                hint="Define a function named TestOneInput(data) in your harness",
                line=1,
            )
        )

    # Warning if FuzzedDataProvider not used
    if "FuzzedDataProvider" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_FDP",
                severity="warning",
                message="FuzzedDataProvider is not used",
                hint="Use FuzzedDataProvider to safely consume and parse fuzz bytes",
                line=1,
            )
        )

    # Warning on surrogate unicode risk
    if "ConsumeUnicode(" in source and "ConsumeUnicodeNoSurrogates" not in source:
        issues.append(
            HarnessIssue(
                code="SURROGATE_UNICODE_RISK",
                severity="warning",
                message="ConsumeUnicode used without ConsumeUnicodeNoSurrogates",
                hint="Use ConsumeUnicodeNoSurrogates to avoid surrogate pair issues",
                line=1,
            )
        )

    # Error on blanket BaseException catch
    if "except BaseException" in source:
        issues.append(
            HarnessIssue(
                code="BLANKET_BASE_EXCEPTION",
                severity="error",
                message="Blanket 'except BaseException' catches too broadly",
                hint="Catch specific exceptions instead of BaseException to avoid hiding real errors",
                line=1,
            )
        )

    return issues


def _lint_go(source: str) -> list[HarnessIssue]:
    """Lint a Go fuzz harness source."""
    issues: list[HarnessIssue] = []

    # Check entrypoint
    if "func Fuzz" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_ENTRYPOINT",
                severity="error",
                message="Missing func Fuzz* entrypoint",
                hint="Define a function: func FuzzXxx(f *testing.F) { ... }",
                line=1,
            )
        )

    # Warning if .Fuzz( not used
    if ".Fuzz(" not in source:
        issues.append(
            HarnessIssue(
                code="MISSING_F_FUZZ",
                severity="warning",
                message="No f.Fuzz() call found",
                hint="Add f.Fuzz(func(t *testing.T, data []byte) { ... }) inside your fuzz function",
                line=1,
            )
        )

    return issues


def lint_structured_harness(
    source: str, language: str = "cpp"
) -> list[HarnessIssue]:
    """Lint a structured fuzz driver and return discovered issues.

    Args:
        source: The harness source code string.
        language: Target language (c, cpp, c++, rust, python, py, go).

    Returns:
        A list of HarnessIssue instances describing problems found.
    """
    # Handle non-string or empty source gracefully
    if not isinstance(source, str) or len(source.strip()) == 0:
        return [
            HarnessIssue(
                code="EMPTY_HARNESS",
                severity="error",
                message="Harness source is empty or not a valid string",
                hint="Provide non-empty fuzz harness source code",
                line=1,
            )
        ]

    # Cap input length to prevent ReDoS / excessive processing
    if len(source) > _MAX_LEN:
        source = source[:_MAX_LEN]

    lang = _normalize_language(language)

    if lang in ("cpp",):
        return _lint_cpp(source)
    elif lang == "rust":
        return _lint_rust(source)
    elif lang == "python":
        return _lint_python(source)
    elif lang == "go":
        return _lint_go(source)
    else:
        # Unknown language - return a single info issue
        return [
            HarnessIssue(
                code="UNSUPPORTED_LANGUAGE",
                severity="info",
                message=f"Language '{language}' is not supported for linting",
                hint="Use one of: c, cpp, c++, rust, python, py, go",
                line=1,
            )
        ]


def suggest_fixes(issues: list[HarnessIssue]) -> list[str]:
    """Return a deduplicated ordered list of repair hint strings.

    Each string is formatted as '[CODE] hint text'.
    Empty hints are excluded and duplicates are removed while preserving order.
    """
    seen: set[str] = set()
    result: list[str] = []
    for issue in issues:
        if not issue.hint:
            continue
        entry = f"[{issue.code}] {issue.hint}"
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return result