from __future__ import annotations

import re

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import (
    StaticAuditReport,
    StaticCheckStep,
    ValidationIssue,
)

SWIFT_ALLOWED_API_METHODS = frozenset(
    {
        "UnsafeBufferPointer",
        "UnsafeRawBufferPointer",
        "Data",
        "String",
        "withUnsafeBytes",
        "withUnsafeBufferPointer",
        "load",
        "count",
        "isEmpty",
        "prefix",
        "suffix",
        "dropFirst",
    }
)
FORBIDDEN_ERRORS = frozenset({"Error", "NSError", "Any"})
FORBIDDEN_REGEXES = [
    r"\bProcess\s*\(",
    r"\bsystem\s*\(",
    r"\bpopen\s*\(",
    r"\bexecv\w*\s*\(",
    r"FileManager\.default\.removeItem",
    r"\bunlink\s*\(",
    r"\bexit\s*\(",
    r"\bsleep\s*\(",
    r"\btry!",
    r"\bfatalError\s*\(",
    r"\bpreconditionFailure\s*\(",
    r"\bcatch\s*(?:_\s*)?\{\s*\}",
]


def _strip_code(code: str) -> tuple[str, list[ValidationIssue]]:
    """Strips comments and strings, checking for syntax errors."""
    issues: list[ValidationIssue] = []
    # Remove block comments /* ... */
    stripped = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    # Remove line comments // ...
    stripped = re.sub(r"//.*", "", stripped)
    # Remove double quoted strings "..."
    stripped = re.sub(r'"[^"\\]*(?:\\.[^"\\]*)*"', "", stripped)
    # Remove single quoted strings '...'
    stripped = re.sub(r"'[^'\\]*(?:\\.[^'\\]*)*'", "", stripped)

    # Check balanced delimiters
    stack: list[str] = []
    mapping = {"(": ")", "[": "]", "{": "}"}
    for char in stripped:
        if char in mapping:
            stack.append(char)
        elif char in mapping.values() and (not stack or mapping[stack.pop()] != char):
            issues.append(
                ValidationIssue(
                    message="Unbalanced delimiters in stripped code",
                    code="swift_syntax_error",
                    severity="error",
                )
            )
            break
    if stack:
        issues.append(
            ValidationIssue(
                message="Unbalanced delimiters in stripped code",
                code="swift_syntax_error",
                severity="error",
            )
        )

    return stripped, issues


def _build_report(
    spec: HarnessSpec, step_name: str, issues: list[ValidationIssue]
) -> StaticAuditReport:
    """Build a StaticAuditReport from a flat issue list, deriving statuses."""
    error_count = sum(1 for i in issues if i.severity == "error")
    warning_count = sum(1 for i in issues if i.severity == "warning")

    if error_count > 0:
        step_status = "failed"
    elif warning_count > 0:
        step_status = "warning"
    else:
        step_status = "passed"

    if error_count > 0:
        overall_status = "HARNESS_DEFECT"
    elif warning_count > 0:
        overall_status = "WARNING_ONLY"
    else:
        overall_status = "CLEAN"

    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status=overall_status,
        steps=[
            StaticCheckStep(
                name=step_name,
                status=step_status,
                tool_used="builtin",
                issues=issues,
            )
        ],
        error_count=error_count,
        warning_count=warning_count,
    )


def validate_swift_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    issues: list[ValidationIssue] = []

    # 1. Strip and check syntax
    _, syntax_issues = _strip_code(emitted_code)
    issues.extend(syntax_issues)

    # 2. Forbidden regexes (severity error)
    for pattern in FORBIDDEN_REGEXES:
        if re.search(pattern, emitted_code):
            issues.append(
                ValidationIssue(
                    message=f"Forbidden pattern matched: {pattern}",
                    code="swift_forbidden_call",
                    severity="error",
                )
            )

    # 3. Force unwrap warning
    if re.search(r"[A-Za-z0-9_\)\]]!(?!=)", emitted_code):
        issues.append(
            ValidationIssue(
                message="Detected force unwrap",
                code="swift_force_unwrap",
                severity="warning",
            )
        )

    # 4. UnsafeBufferPointer size guard warning
    if (
        re.search(r"UnsafeBufferPointer\(start:\s*[^,]+,\s*count:\s*[^)]+\)", emitted_code)
        and not re.search(r"size\s*>\s*0|guard\s+size", emitted_code)
    ):
        issues.append(
            ValidationIssue(
                message="UnsafeBufferPointer used without size guard",
                code="swift_missing_size_guard",
                severity="warning",
            )
        )

    # 8. Raw C-string literal warning
    if "String(cString:" in emitted_code:
        issues.append(
            ValidationIssue(
                message="Raw C-string literal may be unterminated",
                code="swift_raw_cstring_unterminated",
                severity="warning",
            )
        )

    # 9. Manual memory allocation without deallocation warning
    if ".allocate(" in emitted_code and ".deallocate(" not in emitted_code:
        issues.append(
            ValidationIssue(
                message="Manual allocation without matching deallocation",
                code="swift_manual_alloc_leak",
                severity="warning",
            )
        )

    # 10. Leaked async task warning
    if (
        "DispatchQueue.global" in emitted_code
        or re.search(r"\bTask\s*\{", emitted_code)
    ):
        issues.append(
            ValidationIssue(
                message="Async task may not be awaited or cancelled",
                code="swift_leaked_async_task",
                severity="warning",
            )
        )

    # 11. Silent optional try warning
    if "try? " in emitted_code:
        issues.append(
            ValidationIssue(
                message="Silent optional try may hide an error",
                code="swift_silent_try_optional",
                severity="warning",
            )
        )

    # 5. Required boilerplate
    if "@_cdecl(\"LLVMFuzzerTestOneInput\")" not in emitted_code:
        issues.append(
            ValidationIssue(
                message="Missing @_cdecl(\"LLVMFuzzerTestOneInput\")",
                code="swift_missing_cdecl",
                severity="error",
            )
        )
    if "func LLVMFuzzerTestOneInput" not in emitted_code:
        issues.append(
            ValidationIssue(
                message="Missing func LLVMFuzzerTestOneInput",
                code="swift_missing_entry_point",
                severity="error",
            )
        )
    if "return 0" not in emitted_code:
        issues.append(
            ValidationIssue(
                message="Missing 'return 0' in LLVMFuzzerTestOneInput",
                code="swift_missing_return",
                severity="error",
            )
        )

    # 6. calls_target check
    target_name = spec.target_callable.split(".")[-1]
    if not re.search(rf"\b{re.escape(target_name)}\s*\(", emitted_code):
        issues.append(
            ValidationIssue(
                message=f"Target callable {target_name} not called",
                code="swift_target_not_called",
                severity="error",
            )
        )

    # 7. Assertions check
    if "assert(" not in emitted_code and "precondition(" not in emitted_code:
        issues.append(
            ValidationIssue(
                message="No assertions or preconditions found",
                code="swift_no_assertions",
                severity="warning",
            )
        )

    return _build_report(spec, "swift_code_validation", issues)


def validate_swift_spec(spec: HarnessSpec) -> StaticAuditReport:
    issues: list[ValidationIssue] = []

    # Check expected errors
    for err in spec.expected_errors:
        if err in FORBIDDEN_ERRORS:
            issues.append(
                ValidationIssue(
                    message=f"Spec expects forbidden error type: {err}",
                    code="swift_forbidden_expected_error",
                    severity="error",
                )
            )

    # Also validate the harness body itself so forbidden calls and
    # warnings in the spec's harness_body are caught.
    body_issues = validate_swift_code(spec, spec.harness_body).steps[0].issues
    # emit_swift_files wraps spec.harness_body with the @_cdecl wrapper,
    # so these full-file wrapper issues are already handled at emit time.
    wrapper_codes = {"swift_missing_cdecl", "swift_missing_entry_point", "swift_missing_return"}
    body_issues = [i for i in body_issues if i.code not in wrapper_codes]
    issues.extend(body_issues)

    return _build_report(spec, "swift_spec_validation", issues)
