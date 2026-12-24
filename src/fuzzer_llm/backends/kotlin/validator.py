from __future__ import annotations

import re

from fuzzer_llm.backends.kotlin.emitter import render_kotlin_source
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

KOTLIN_ALLOWED_FDP_METHODS: frozenset[str] = frozenset({
    "consumeBoolean", "consumeByte", "consumeBytes", "consumeChar",
    "consumeCharNoSurrogates", "consumeDouble", "consumeFloat", "consumeInt",
    "consumeLong", "consumeRemainingAsBytes", "consumeRemainingAsString",
    "consumeShort", "consumeString", "consumeAsciiString", "pickValue",
    "remainingBytes"
})

FORBIDDEN_ERRORS: frozenset[str] = frozenset({
    "Exception", "Throwable", "Error", "RuntimeException"
})

FORBIDDEN_REGEXES = [
    r"Runtime\.getRuntime\(\)\.exec",
    r"\bProcessBuilder\b",
    r"\bSystem\.exit\s*\(",
    r"\bThread\.sleep\s*\(",
    r"\.deleteRecursively\s*\(",
    r"catch\s*\(\s*[A-Za-z_]*\s*:\s*Throwable\s*\)",
    r"catch\s*\([^)]*\)\s*\{\s*\}"
]

_KOTLIN_SCOPE_METHODS: frozenset[str] = frozenset({
    "let", "run", "with", "apply", "also", "takeIf", "takeUnless",
    "toString", "hashCode", "equals",
})

def _strip_comments_and_strings(code: str) -> str:
    # Remove block comments
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    # Remove line comments
    code = re.sub(r"//.*", "", code)
    # Remove raw triple-quoted strings before regular double-quoted strings
    code = re.sub(r'""".*?"""', "", code, flags=re.DOTALL)
    # Remove strings (handle single and double quotes)
    code = re.sub(r"\"(?:\\.|[^\"\\])*\"", "", code)
    code = re.sub(r"'(?:\\.|[^'\\])*'", "", code)
    return code

def _check_syntax(code: str) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    # Balanced delimiters
    stack: list[tuple[str, int]] = []
    pairs = {')': '(', '}': '{', ']': '['}
    stripped = _strip_comments_and_strings(code)

    for i, char in enumerate(stripped):
        if char in '({[':
            stack.append((char, i))
        elif char in ')}]':
            if not stack or stack[-1][0] != pairs[char]:
                issues.append(ValidationIssue(
                    code="unbalanced_delimiters",
                    severity="error",
                    message=f"Unbalanced delimiter '{char}'",
                    line=0  # Simplified
                ))
                break
            stack.pop()

    if stack and not any(i.code == "unbalanced_delimiters" for i in issues):
        issues.append(ValidationIssue(
            code="unbalanced_delimiters",
            severity="error",
            message="Unbalanced delimiters remaining",
            line=0
        ))

    # Required elements
    if "@JvmStatic" not in code:
        issues.append(ValidationIssue(
            code="kotlin_missing_jvmstatic",
            severity="error",
            message="Missing @JvmStatic annotation",
            line=0
        ))

    if "fun fuzzerTestOneInput" not in code:
        issues.append(ValidationIssue(
            code="kotlin_missing_test_fun",
            severity="error",
            message="Missing 'fun fuzzerTestOneInput'",
            line=0
        ))

    return issues

def _check_stub_harness(stripped_code: str) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    # Flag TODO( or NotImplementedError
    if re.search(r"\bTODO\s*\(", stripped_code) or "NotImplementedError" in stripped_code:
        issues.append(ValidationIssue(
            code="stub_harness_body",
            severity="error",
            message="Stub harness body detected (TODO or NotImplementedError)",
            line=0
        ))
    # Flag empty fuzz body (very basic check: if the function body is just {})
    # This is hard to do perfectly without a parser, but we check for common patterns
    # like a function that contains nothing but whitespace/comments.
    # For this milestone, we focus on the explicit TODO/NotImplemented requirement.
    return issues

def validate_kotlin_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    steps: list[StaticCheckStep] = []
    stripped = _strip_comments_and_strings(emitted_code)

    # 1. Syntax (includes balanced delimiters)
    syntax_issues = _check_syntax(emitted_code)
    if syntax_issues:
        steps.append(StaticCheckStep(name="syntax", status="failed", issues=syntax_issues))
    else:
        steps.append(StaticCheckStep(name="syntax", status="passed"))

    # 2. Stub Harness Check
    stub_issues = _check_stub_harness(stripped)
    if stub_issues:
        steps.append(StaticCheckStep(name="stub_check", status="failed", issues=stub_issues))
    else:
        steps.append(StaticCheckStep(name="stub_check", status="passed"))

    # 3. Forbidden Regexes
    regex_issues: list[ValidationIssue] = []
    for pattern in FORBIDDEN_REGEXES:
        for _ in re.finditer(pattern, stripped):
            regex_issues.append(ValidationIssue(
                code="kotlin_forbidden_call",
                severity="error",
                message=f"Forbidden pattern detected: {pattern}",
                line=0
            ))
    if regex_issues:
        steps.append(StaticCheckStep(name="forbidden_calls", status="failed", issues=regex_issues))
    else:
        steps.append(StaticCheckStep(name="forbidden_calls", status="passed"))

    # 4. FDP Method Validation
    fdp_issues: list[ValidationIssue] = []
    fdp_pattern = r"\b(?:data|fdp|provider)\.([A-Za-z_][A-Za-z0-9_]*)\s*\("
    for match in re.finditer(fdp_pattern, stripped):
        method_name = match.group(1)
        if method_name in _KOTLIN_SCOPE_METHODS:
            continue
        if method_name not in KOTLIN_ALLOWED_FDP_METHODS:
            fdp_issues.append(ValidationIssue(
                code="invalid_fdp_method",
                severity="error",
                message=f"Unknown FDP method: {method_name}",
                line=0
            ))
    steps.append(StaticCheckStep(
        name="fdp_method_validation",
        status="failed" if fdp_issues else "passed",
        issues=fdp_issues,
    ))

    # 5. Unbounded Allocation
    alloc_issues: list[ValidationIssue] = []
    alloc_pattern = r"(?:ByteArray|Array)\s*\(\s*(?:data|fdp|provider)\.consumeInt\(\s*\)\s*\)"
    for _ in re.finditer(alloc_pattern, stripped):
        alloc_issues.append(ValidationIssue(
            code="kotlin_unbounded_array_alloc",
            severity="error",
            message="Unbounded array allocation detected",
            line=0
        ))
    steps.append(StaticCheckStep(
        name="unbounded_allocation",
        status="failed" if alloc_issues else "passed",
        issues=alloc_issues,
    ))

    # 6. Force Unwrap
    unwrap_issues: list[ValidationIssue] = []
    if "!!" in stripped:
        unwrap_issues.append(ValidationIssue(
            code="kotlin_force_unwrap",
            severity="warning",
            message="Force non-null assertion (!!) used",
            line=0
        ))
    steps.append(StaticCheckStep(
        name="force_unwrap",
        status="warning" if unwrap_issues else "passed",
        issues=unwrap_issues,
    ))

    # 7. Deep Hardening Warnings
    warning_issues: list[ValidationIssue] = []
    if re.search(r"\bGlobalScope\.(?:launch|async)\b", stripped):
        warning_issues.append(ValidationIssue(
            code="kotlin_global_scope",
            severity="warning",
            message="GlobalScope.launch/async used outside sandbox",
            line=0
        ))
    if re.search(r"\.write(?:Text|Bytes)\s*\(", stripped) and not re.search(
        r"\b(?:createTempFile|createTempDir|Files\.createTemp\w*|File\.createTempFile)\b",
        stripped,
    ):
        warning_issues.append(ValidationIssue(
            code="kotlin_unsandboxed_file_write",
            severity="warning",
            message="Unsandboxed file write detected",
            line=0
        ))
    if re.search(r"\brunBlocking\b", stripped) and spec.strategy != "async_coroutine":
        warning_issues.append(ValidationIssue(
            code="kotlin_run_blocking_hint",
            severity="warning",
            message="runBlocking used outside async_coroutine strategy",
            line=0
        ))
    if warning_issues:
        steps.append(StaticCheckStep(name="deep_hardening", status="warning", issues=warning_issues))
    else:
        steps.append(StaticCheckStep(name="deep_hardening", status="passed"))

    # 8. Calls Target check
    target_name = spec.target_callable.split(".")[-1]
    target_found = bool(re.search(rf"\b{re.escape(target_name)}\s*\(", stripped))
    target_issues: list[ValidationIssue] = []
    if not target_found:
        target_issues.append(ValidationIssue(
            code="target_not_called",
            severity="error",
            message=f"Target callable {spec.target_callable!r} is never called.",
            line=0,
        ))
    steps.append(StaticCheckStep(
        name="target_call",
        status="failed" if target_issues else "passed",
        issues=target_issues,
    ))

    # Aggregating issues
    all_issues = (
        syntax_issues + stub_issues + regex_issues + fdp_issues +
        alloc_issues + unwrap_issues + warning_issues + target_issues
    )

    # API Calls check (FDP calls)
    api_calls = re.findall(r"\b(?:data|fdp|provider)\.\w+\s*\(", stripped)

    # Assertions check
    has_assertions = any(x in stripped for x in ["require(", "check(", "assert("])

    err_cnt = len([i for i in all_issues if i.severity == "error"])
    warn_cnt = len([i for i in all_issues if i.severity == "warning"])

    status = "CLEAN"
    if err_cnt > 0:
        status = "HARNESS_DEFECT"
    elif warn_cnt > 0:
        status = "WARNING_ONLY"

    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status=status,
        steps=steps,
        api_calls=api_calls,
        calls_target=target_found,
        has_assertions=has_assertions,
        error_count=err_cnt,
        warning_count=warn_cnt
    )

def validate_kotlin_spec(spec: HarnessSpec) -> StaticAuditReport:
    spec_issues: list[ValidationIssue] = []
    for err in spec.expected_errors:
        if err in FORBIDDEN_ERRORS:
            spec_issues.append(ValidationIssue(
                code="forbidden_expected_error",
                severity="error",
                message=f"Spec expects forbidden error: {err}",
                line=0
            ))

    emitted_code = render_kotlin_source(spec)
    report = validate_kotlin_code(spec, emitted_code)

    if spec_issues:
        spec_err_cnt = len([i for i in spec_issues if i.severity == "error"])
        spec_warn_cnt = len([i for i in spec_issues if i.severity == "warning"])

        report = StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status=(
                "HARNESS_DEFECT"
                if report.error_count + spec_err_cnt > 0
                else "WARNING_ONLY"
                if report.warning_count + spec_warn_cnt > 0
                else "CLEAN"
            ),
            steps=[*report.steps, StaticCheckStep(
                name="kotlin_spec_validation",
                status="failed",
                tool_used="builtin",
                issues=spec_issues,
            )],
            api_calls=report.api_calls,
            calls_target=report.calls_target,
            has_assertions=report.has_assertions,
            error_count=report.error_count + spec_err_cnt,
            warning_count=report.warning_count + spec_warn_cnt,
        )

    return report
