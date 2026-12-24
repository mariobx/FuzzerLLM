"""Static-only tree-sitter validator for C and C++ fuzz harnesses."""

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
    r"(?:\b(?:system|popen|execv|execve|execl|fork|dlopen|unlink|mktemp)\s*\(|(?<![:.>])\bremove\s*\()"
)
_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)
_FDP_CALL_RE = re.compile(r"\b(?:fdp|provider)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>\s*)?\(")
_CATCH_ALL_EMPTY_RE = re.compile(r"catch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}", re.DOTALL)
_C_INVALID_RANGE_RE = re.compile(
    r"ConsumeIntegralInRange<[^>]*>\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\)"
)
_C_ALLOC_RE = re.compile(r"\b(?:malloc|calloc|strdup)\s*\(")
_C_FREE_RE = re.compile(r"\bfree\s*\(")
_C_UNBOUNDED_MALLOC_RE = re.compile(r"\bmalloc\s*\(\s*size\b")
_C_FOPEN_RE = re.compile(r"\bfopen\s*\(")
_C_FCLOSE_RE = re.compile(r"\bfclose\s*\(")
_C_UNSAFE_STR_RE = re.compile(r"\b(?:gets|sprintf|strcpy|strcat)\s*\(")
_CXX_NEW_RE = re.compile(r"\bnew\s+[A-Za-z_]")
_CXX_DELETE_RE = re.compile(r"\bdelete\b")
_CXX_UNIQUE_PTR_RE = re.compile(r"unique_ptr|shared_ptr|make_unique|make_shared")
_CXX_EMPTY_CATCH_RE = re.compile(
    r"catch\s*\([^)]*std::exception[^)]*\)\s*\{\s*\}", re.DOTALL
)
_CXX_REINTERPRET_CAST_RE = re.compile(r"reinterpret_cast<")
_C_STR_CAST_RE = re.compile(
    r"\(\s*const\s+char\s*\*\s*\)\s*data|\b(?:strlen|strcmp|strtol)\s*\(\s*(?:\([^)]*\)\s*)?data\b"
)


def _has_syntax_errors(code: str, is_cpp: bool) -> list[ValidationIssue]:
    """Check for syntax errors and unbalanced delimiters using tree-sitter."""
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

    # Unbalanced delimiters check (manual fallback for robustness)
    stack: list[str] = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    openers = set(pairs.keys())
    closers = set(pairs.values())

    # Simple state machine to skip strings and comments
    i = 0
    while i < len(code):
        if code[i : i + 2] == "//":
            i = code.find("\n", i)
            if i == -1:
                break
        elif code[i : i + 2] == "/*":
            i = code.find("*/", i)
            if i == -1:
                break
            i += 2
        elif code[i] == '"':
            j = i + 1
            while j < len(code):
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == '"':
                    break
                j += 1
            i = j
        elif code[i] == "'":
            j = i + 1
            while j < len(code):
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == "'":
                    break
                j += 1
            i = j
        elif code[i] in openers:
            stack.append(code[i])
        elif code[i] in closers and (not stack or pairs[stack.pop()] != code[i]):
            issues.append(
                ValidationIssue(
                    code="unbalanced_delimiters",
                    message=f"Unbalanced delimiter '{code[i]}' found.",
                    line=code.count("\n", 0, i) + 1,
                )
            )
            break
        i += 1

    if stack:
        issues.append(
            ValidationIssue(
                code="unbalanced_delimiters",
                message=f"Unclosed delimiters: {stack}",
                line=code.count("\n", 0, len(code)) + 1,
            )
        )

    return issues


def validate_c_cpp_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    """Run all static anti-cheat & safety checks on emitted C/C++ harness source."""
    is_cpp = spec.language == "cpp"
    parse_issues = _has_syntax_errors(emitted_code, is_cpp)
    issues: list[ValidationIssue] = []

    # 1. Entrypoint signature validation
    if is_cpp:
        # Check for extern "C" and correct signature
        match = re.search(
            r'extern\s+"C"\s+int\s+LLVMFuzzerTestOneInput\s*\(\s*const\s+uint8_t\s*\*\s*([^,]+)\s*,\s*size_t\s*([^)]*)\)',
            emitted_code,
        )
        if not match:
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message='C++ harness must define `extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`.',
                )
            )
        elif match.group(1).strip() != "data" or match.group(2).strip() != "size":
            # Note: We allow some whitespace, but the names are standard for libfuzzer
            pass
    else:
        if not re.search(
            r"\bint\s+LLVMFuzzerTestOneInput\s*\(\s*const\s+uint8_t\s*\*\s*[^,]+\s*,\s*size_t\s*[^)]*\)",
            emitted_code,
        ):
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message="C harness must define `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`.",
                )
            )

    # 2. FuzzedDataProvider include check
    if is_cpp:
        uses_fdp = any(
            re.search(r"\b(?:fdp|provider)\s*\.", line) for line in emitted_code.splitlines()
        )
        if uses_fdp and "fuzzer/FuzzedDataProvider.h" not in emitted_code:
            issues.append(
                ValidationIssue(
                    code="missing_fdp_include",
                    message="`FuzzedDataProvider` used but `fuzzer/FuzzedDataProvider.h` is not included.",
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

    # 4. Forbidden includes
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
    target_bare = spec.target_callable.split("::")[-1].split(".")[-1].strip()
    if target_bare.startswith("~"):
        calls_target = bool(re.search(rf"{re.escape(target_bare)}\s*\(", emitted_code))
    elif target_bare.startswith("operator"):
        op_sym = target_bare[len("operator") :]
        calls_target = bool(
            re.search(rf"\boperator\s*{re.escape(op_sym)}\s*\(", emitted_code)
            or (op_sym and not op_sym.isalpha() and op_sym in spec.harness_body)
            or re.search(rf"\b{re.escape(target_bare)}\s*\(", emitted_code)
        )
    else:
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

    # 11. C deep hardening
    if not is_cpp:
        if _C_ALLOC_RE.search(emitted_code) and not _C_FREE_RE.search(emitted_code):
            issues.append(
                ValidationIssue(
                    code="c_alloc_without_free",
                    message="Memory allocated with malloc/calloc/strdup without a matching free.",
                    severity="warning",
                )
            )
        if _C_UNBOUNDED_MALLOC_RE.search(emitted_code) and not re.search(
            r"\bsize\s*[<>]", spec.harness_body
        ):
            issues.append(
                ValidationIssue(
                    code="c_unbounded_malloc",
                    message="malloc(size) without a size bound check in harness_body.",
                    severity="warning",
                )
            )
        if _C_FOPEN_RE.search(emitted_code) and not _C_FCLOSE_RE.search(emitted_code):
            issues.append(
                ValidationIssue(
                    code="c_file_without_fclose",
                    message="File opened with fopen() without a matching fclose().",
                    severity="warning",
                )
            )
        for m in _C_UNSAFE_STR_RE.finditer(emitted_code):
            issues.append(
                ValidationIssue(
                    code="c_unsafe_str_api",
                    message=f"Unsafe string function {m.group(0).strip()!r} (use bounded variant).",
                    severity="warning",
                )
            )

    # 12. C++ deep hardening
    if is_cpp:
        if _CXX_NEW_RE.search(emitted_code) and not (
            _CXX_DELETE_RE.search(emitted_code)
            or _CXX_UNIQUE_PTR_RE.search(emitted_code)
        ):
            issues.append(
                ValidationIssue(
                    code="cpp_raw_new_without_delete",
                    message="Raw `new` allocation without `delete` or smart-pointer RAII.",
                    severity="warning",
                )
            )
        for _ in _CXX_EMPTY_CATCH_RE.finditer(emitted_code):
            issues.append(
                ValidationIssue(
                    code="cpp_empty_std_exception_catch",
                    message="Empty `catch (std::exception)` swallows an exception.",
                    severity="error",
                )
            )
        if _CXX_REINTERPRET_CAST_RE.search(emitted_code):
            issues.append(
                ValidationIssue(
                    code="cpp_reinterpret_cast",
                    message="`reinterpret_cast` is unsafe; prefer a safer cast.",
                    severity="warning",
                )
            )
        for m in _C_INVALID_RANGE_RE.finditer(emitted_code):
            g1, g2 = int(m.group(1)), int(m.group(2))
            if g1 > g2:
                issues.append(
                    ValidationIssue(
                        code="cpp_fdp_inverted_range",
                        message=f"{m.group(0)} has inverted range [{g1}, {g2}].",
                        severity="error",
                    )
                )

    # 13. Dict token validation
    for token in spec.dict_tokens:
        if not token or len(token) > 128:
            issues.append(
                ValidationIssue(
                    code="invalid_dict_token",
                    message=f"Dict token {token!r} is empty or too long (>128).",
                    severity="warning",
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
