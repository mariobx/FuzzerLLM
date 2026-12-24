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
    """Strip Swift comments (including nested block comments) and string literals, checking balanced delimiters."""
    issues: list[ValidationIssue] = []
    out: list[str] = []
    i = 0
    n = len(code)
    block_depth = 0

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        # Start of nested block comment
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue

        # Line comment // ...
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue

        # Multiline string literal """ ... """
        if code[i : i + 3] == '"""':
            i += 3
            while i < n and code[i : i + 3] != '"""':
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if code[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 3
            continue

        # Double-quoted string literal "..."
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            i += 1
            continue

        # Single-quoted literal '...'
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            i += 1
            continue

        out.append(ch)
        i += 1

    stripped = "".join(out)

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


def _check_stub_body(stripped: str) -> list[ValidationIssue]:
    """Detect placeholder stub bodies in Swift code."""
    issues: list[ValidationIssue] = []
    if re.search(r'\bfatalError\s*\(\s*["\'](?:TODO|not implemented)["\']\s*\)', stripped):
        issues.append(
            ValidationIssue(
                message='Placeholder stub body detected: fatalError("TODO")',
                code="stub_harness_body",
                severity="error",
            )
        )
    return issues


def _build_report(
    spec: HarnessSpec,
    step_name: str,
    issues: list[ValidationIssue],
    *,
    api_calls: list[str] | None = None,
    calls_target: bool = False,
    has_assertions: bool = False,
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
        api_calls=api_calls or [],
        calls_target=calls_target,
        has_assertions=has_assertions,
        error_count=error_count,
        warning_count=warning_count,
    )


def validate_swift_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    issues: list[ValidationIssue] = []

    # 1. Strip and check syntax
    stripped, syntax_issues = _strip_code(emitted_code)
    issues.extend(syntax_issues)

    # 2. Stub body check (on raw code so quoted "TODO" literals remain visible)
    issues.extend(_check_stub_body(emitted_code))

    # 3. Forbidden regexes (severity error) on stripped code
    for pattern in FORBIDDEN_REGEXES:
        if re.search(pattern, stripped):
            issues.append(
                ValidationIssue(
                    message=f"Forbidden pattern matched: {pattern}",
                    code="swift_forbidden_call",
                    severity="error",
                )
            )

    # 4. Force unwrap warning (on stripped code so '// awesome!' isn't flagged)
    if re.search(r"[A-Za-z0-9_\)\]]!(?!=)", stripped):
        issues.append(
            ValidationIssue(
                message="Detected force unwrap",
                code="swift_force_unwrap",
                severity="warning",
            )
        )

    # 5. UnsafeBufferPointer size guard warning
    if (
        re.search(r"UnsafeBufferPointer\(start:\s*[^,]+,\s*count:\s*[^)]+\)", stripped)
        and not re.search(r"size\s*>\s*0|guard\s+size", stripped)
    ):
        issues.append(
            ValidationIssue(
                message="UnsafeBufferPointer used without size guard",
                code="swift_missing_size_guard",
                severity="warning",
            )
        )

    # 6. Raw C-string literal warning
    if "String(cString:" in stripped:
        issues.append(
            ValidationIssue(
                message="Raw C-string literal may be unterminated",
                code="swift_raw_cstring_unterminated",
                severity="warning",
            )
        )

    # 7. Manual memory allocation without deallocation warning
    if ".allocate(" in stripped and ".deallocate(" not in stripped:
        issues.append(
            ValidationIssue(
                message="Manual allocation without matching deallocation",
                code="swift_manual_alloc_leak",
                severity="warning",
            )
        )

    # 8. Leaked async task warning
    if (
        "DispatchQueue.global" in stripped
        or re.search(r"\bTask\s*\{", stripped)
    ):
        issues.append(
            ValidationIssue(
                message="Async task may not be awaited or cancelled",
                code="swift_leaked_async_task",
                severity="warning",
            )
        )

    # 9. Silent optional try warning
    if "try? " in stripped:
        issues.append(
            ValidationIssue(
                message="Silent optional try may hide an error",
                code="swift_silent_try_optional",
                severity="warning",
            )
        )

    # 10. Required boilerplate
    if '@_cdecl("LLVMFuzzerTestOneInput")' not in emitted_code:
        issues.append(
            ValidationIssue(
                message='Missing @_cdecl("LLVMFuzzerTestOneInput")',
                code="swift_missing_cdecl",
                severity="error",
            )
        )
    if "func LLVMFuzzerTestOneInput" not in stripped:
        issues.append(
            ValidationIssue(
                message="Missing func LLVMFuzzerTestOneInput",
                code="swift_missing_entry_point",
                severity="error",
            )
        )
    if "return 0" not in stripped:
        issues.append(
            ValidationIssue(
                message="Missing 'return 0' in LLVMFuzzerTestOneInput",
                code="swift_missing_return",
                severity="error",
            )
        )

    # 11. calls_target check
    target_name = spec.target_callable.split(".")[-1]
    calls_target = bool(re.search(rf"\b{re.escape(target_name)}\s*\(", stripped))
    if not calls_target:
        issues.append(
            ValidationIssue(
                message=f"Target callable {target_name} not called",
                code="swift_target_not_called",
                severity="error",
            )
        )

    # 12. Input ignored check
    body_stripped, _ = _strip_code(spec.harness_body)
    if not re.search(r"\b(?:data|size)\b(?!\s*:)", body_stripped):
        issues.append(
            ValidationIssue(
                message="Fuzz input (`data`/`size`) is unused in harness_body.",
                code="swift_input_ignored",
                severity="error",
            )
        )

    # 13. Populate api_calls and has_assertions consistently with other backends
    api_calls = sorted(
        {m for m in SWIFT_ALLOWED_API_METHODS if re.search(rf"\b{re.escape(m)}\b", stripped)}
    )
    has_assertions = "assert(" in stripped or "precondition(" in stripped

    return _build_report(
        spec,
        "swift_code_validation",
        issues,
        api_calls=api_calls,
        calls_target=calls_target,
        has_assertions=has_assertions,
    )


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

    # Validate helper_code for forbidden calls/syntax as well
    if spec.helper_code.strip():
        helper_report = validate_swift_code(spec, spec.helper_code)
        helper_ignore = {
            "swift_missing_cdecl",
            "swift_missing_entry_point",
            "swift_missing_return",
            "swift_missing_size_guard",
            "swift_target_not_called",
            "swift_input_ignored",
        }
        issues.extend(i for i in helper_report.steps[0].issues if i.code not in helper_ignore)

    # Validate harness_body while ignoring wrapper boilerplate that emit_swift_files adds
    # (including `guard size > 0 else { return 0 }`).
    body_report = validate_swift_code(spec, spec.harness_body)
    wrapper_codes = {
        "swift_missing_cdecl",
        "swift_missing_entry_point",
        "swift_missing_return",
        "swift_missing_size_guard",
    }
    issues.extend(i for i in body_report.steps[0].issues if i.code not in wrapper_codes)

    return _build_report(
        spec,
        "swift_spec_validation",
        issues,
        api_calls=body_report.api_calls,
        calls_target=body_report.calls_target,
        has_assertions=body_report.has_assertions,
    )
