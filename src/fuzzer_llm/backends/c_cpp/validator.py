"""Static-only tree-sitter validator for C and C++ fuzz harnesses (10 rules)."""

from __future__ import annotations

import re

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Node, Parser

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

CPP_VALID_FDP_METHODS: frozenset[str] = frozenset(
    {
        "ConsumeBool",
        "ConsumeBytes",
        "ConsumeBytesAsString",
        "ConsumeBytesWithTerminator",
        "ConsumeData",
        "ConsumeEnum",
        "ConsumeFloatingPoint",
        "ConsumeFloatingPointInRange",
        "ConsumeIntegral",
        "ConsumeIntegralInRange",
        "ConsumeProbability",
        "ConsumeRandomLengthString",
        "ConsumeRemainingBytes",
        "ConsumeRemainingBytesAsString",
        "PickValueInArray",
        "remaining_bytes",
    }
)

_FORBIDDEN_CALL_RE = re.compile(
    r"\b(?:system|popen|execv|execve|execl|fork|dlopen|remove|unlink|mktemp)\s*\("
)
_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)
_FDP_CALL_RE = re.compile(r"\b(?:fdp|provider)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>\s*)?\(")
_CATCH_ALL_EMPTY_RE = re.compile(r"catch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}", re.DOTALL)
_C_STR_CAST_RE = re.compile(r"\(\s*const\s+char\s*\*\s*\)\s*data|\b(?:strlen|strcmp|strtol)\s*\(\s*(?:\([^)]*\)\s*)?data\b")


def _has_syntax_errors(code: str, is_cpp: bool) -> list[ValidationIssue]:
    lang = Language(tree_sitter_cpp.language() if is_cpp else tree_sitter_c.language())
    parser = Parser(lang)
    tree = parser.parse(code.encode("utf-8"))
    issues: list[ValidationIssue] = []

    def walk(node: Node) -> None:
        if node.type == "ERROR" or node.is_missing:
            issues.append(
                ValidationIssue(
                    code="tree_sitter_parse",
                    message=f"Syntax {node.type} near line {node.start_point[0] + 1}.",
                    line=node.start_point[0] + 1,
                    column=node.start_point[1] + 1,
                )
            )
            if len(issues) >= 10:
                return
        for ch in node.children:
            walk(ch)

    walk(tree.root_node)
    return issues


def validate_c_cpp_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    """Run all 10 static anti-cheat & safety checks on emitted C/C++ harness source."""
    is_cpp = spec.language == "cpp"
    parse_issues = _has_syntax_errors(emitted_code, is_cpp)
    issues: list[ValidationIssue] = []

    # 2. Entrypoint present
    if is_cpp:
        if not re.search(r'extern\s+"C"\s+int\s+LLVMFuzzerTestOneInput\s*\(', emitted_code):
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message='C++ harness must define `extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`.',
                )
            )
    else:
        if not re.search(r"\bint\s+LLVMFuzzerTestOneInput\s*\(", emitted_code):
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message="C harness must define `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`.",
                )
            )

    # 3. Forbidden constructs
    for m in _FORBIDDEN_CALL_RE.finditer(emitted_code):
        issues.append(
            ValidationIssue(
                code="forbidden_construct",
                message=f"Forbidden call {m.group(0).strip()!r} found.",
            )
        )

    # 4. Forbidden includes (absolute or parent traversal)
    for m in _INCLUDE_RE.finditer(emitted_code):
        inc = m.group(1)
        if inc.startswith("/") or ".." in inc.split("/"):
            issues.append(
                ValidationIssue(
                    code="forbidden_include",
                    message=f"Forbidden include path {inc!r} (absolute or '..' traversal).",
                )
            )

    # 5. C++ FuzzedDataProvider allowlist
    api_calls: list[str] = []
    if is_cpp:
        for m in _FDP_CALL_RE.finditer(emitted_code):
            method = m.group(1)
            if method not in CPP_VALID_FDP_METHODS:
                issues.append(
                    ValidationIssue(
                        code="invalid_fdp_method",
                        message=f"FuzzedDataProvider method {method!r} is not in CPP_VALID_FDP_METHODS.",
                    )
                )
            else:
                api_calls.append(method)

    # 6. Target called
    target_bare = spec.target_callable.split("::")[-1].split(".")[-1]
    calls_target = bool(re.search(rf"\b{re.escape(target_bare)}\s*\(", emitted_code))
    if not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never called.",
            )
        )

    # 7. C++ catch (...) {} empty swallow
    if is_cpp and _CATCH_ALL_EMPTY_RE.search(emitted_code):
        issues.append(
            ValidationIssue(
                code="catch_all_swallow",
                message="Empty `catch (...) {}` block swallows crashes/exceptions.",
            )
        )

    # 8. C null-termination warning
    if not is_cpp and _C_STR_CAST_RE.search(emitted_code):
        issues.append(
            ValidationIssue(
                code="null_termination_warning",
                message="Raw `data` passed to string function/cast without null-terminated copy.",
                severity="warning",
            )
        )

    # 9. C missing size guard warning
    if not is_cpp and re.search(r"\bdata\s*\[", emitted_code) and "size" not in spec.harness_body:
        issues.append(
            ValidationIssue(
                code="missing_size_guard",
                message="Direct indexing into `data[]` without checking `size`.",
                severity="warning",
            )
        )

    # 10. Input ignored
    if not re.search(r"\b(?:data|size|fdp|provider)\b", spec.harness_body):
        issues.append(
            ValidationIssue(
                code="input_ignored",
                message="Fuzz input (`data`/`size`/`fdp`/`provider`) is never referenced in harness_body.",
            )
        )

    steps = [
        StaticCheckStep(
            name="tree_sitter_parse",
            status="failed" if parse_issues else "passed",
            tool_used="tree-sitter-cpp" if is_cpp else "tree-sitter-c",
            issues=parse_issues,
        ),
        StaticCheckStep(
            name="c_cpp_anti_cheat",
            status=(
                "failed"
                if any(i.severity == "error" for i in issues)
                else ("warning" if issues else "passed")
            ),
            tool_used="builtin",
            issues=issues,
        ),
    ]
    err_cnt = sum(1 for s in steps if s.status == "failed")
    warn_cnt = sum(1 for s in steps if s.status == "warning")
    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status="HARNESS_DEFECT" if err_cnt else ("WARNING_ONLY" if warn_cnt else "CLEAN"),
        steps=steps,
        api_calls=sorted(set(api_calls)),
        calls_target=calls_target,
        has_assertions=("assert(" in emitted_code),
        error_count=err_cnt,
        warning_count=warn_cnt,
    )


def validate_c_cpp_spec(spec: HarnessSpec) -> StaticAuditReport:
    """Wrap spec body in canonical LLVMFuzzerTestOneInput and validate statically."""
    from fuzzer_llm.backends.c_cpp.emitter import render_c_cpp_source

    return validate_c_cpp_code(spec, render_c_cpp_source(spec))
