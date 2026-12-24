"""Static-only AST validator for Python/Atheris harness specs (11 rules)."""

from __future__ import annotations

import ast
import re

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

PYTHON_VALID_FDP_METHODS: frozenset[str] = frozenset(
    {
        "ConsumeBool",
        "ConsumeBytes",
        "ConsumeFloat",
        "ConsumeFloatInRange",
        "ConsumeFloatList",
        "ConsumeFloatListInRange",
        "ConsumeInt",
        "ConsumeIntInRange",
        "ConsumeIntList",
        "ConsumeIntListInRange",
        "ConsumeProbability",
        "ConsumeProbabilityList",
        "ConsumeRegularFloat",
        "ConsumeRegularFloatList",
        "ConsumeString",
        "ConsumeUInt",
        "ConsumeUnicode",
        "ConsumeUnicodeNoSurrogates",
        "PickValueInList",
        "buffer",
        "remaining_bytes",
    }
)

FORBIDDEN_EXCEPTIONS: frozenset[str] = frozenset(
    {
        "Exception",
        "BaseException",
        "AssertionError",
        "MemoryError",
        "RecursionError",
        "SystemExit",
        "KeyboardInterrupt",
    }
)

_FORBIDDEN_SUBSTRINGS = ("subprocess", "os.system", "os.popen", "pip install", "__import__")
_FORBIDDEN_CALL_NAMES = frozenset({"eval", "exec", "__import__"})
_FDP_ALIASES = frozenset({"fdp", "data_provider", "provider"})
_INDENT_SPACE = "    "
_TARGET_QUAL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _wrap_body(body: str) -> str:
    indented = "\n".join(
        (_INDENT_SPACE + line) if line.strip() else "" for line in (body.splitlines() or ["pass"])
    )
    return f"def TestOneInput(data: bytes) -> None:\n{indented}\n"


def _exception_names(exc_type: ast.expr | None) -> list[str]:
    if exc_type is None:
        return []
    if isinstance(exc_type, ast.Name):
        return [exc_type.id]
    if isinstance(exc_type, ast.Attribute):
        return [exc_type.attr]
    if isinstance(exc_type, ast.Tuple):
        names: list[str] = []
        for elt in exc_type.elts:
            names.extend(_exception_names(elt))
        return names
    return []


def _extract_bare_patch_names(trees: list[ast.AST]) -> set[str]:
    names: set[str] = set()
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in ("unittest.mock", "mock"):
                for alias in node.names:
                    if alias.name == "patch":
                        names.add(alias.asname or alias.name)
    return names


def _is_patch_call(fn: ast.expr, bare_patch_names: set[str]) -> bool:
    if isinstance(fn, ast.Name):
        return fn.id in bare_patch_names
    if isinstance(fn, ast.Attribute):
        if fn.attr == "patch":
            if isinstance(fn.value, ast.Name) and fn.value.id in ("mock", "unittest"):
                return True
            if (
                isinstance(fn.value, ast.Attribute)
                and fn.value.attr == "mock"
                and isinstance(fn.value.value, ast.Name)
                and fn.value.value.id == "unittest"
            ):
                return True
        if fn.attr == "object" and isinstance(fn.value, ast.Attribute):
            return _is_patch_call(fn.value, bare_patch_names)
    return False


def _walk_common_rules(
    tree: ast.AST,
    target_bare: str,
    issues: list[ValidationIssue],
    *,
    bare_patch_names: set[str] | None = None,
) -> tuple[list[str], bool, bool]:
    api_calls: list[str] = []
    calls_target = False
    has_assertions = False
    patch_names = bare_patch_names or set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            has_assertions = True

        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                issues.append(
                    ValidationIssue(
                        code="forbidden_exception_swallow",
                        message="Bare `except:` clause is forbidden.",
                        line=getattr(node, "lineno", 0),
                    )
                )
            else:
                names = _exception_names(node.type)
                for name in names:
                    if name in FORBIDDEN_EXCEPTIONS:
                        issues.append(
                            ValidationIssue(
                                code="forbidden_exception_swallow",
                                message=f"Swallowing {name!r} is forbidden.",
                                line=getattr(node, "lineno", 0),
                            )
                        )
                if not any(n in FORBIDDEN_EXCEPTIONS for n in names) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    issues.append(
                        ValidationIssue(
                            code="silent_narrow_except_pass",
                            message="Narrow except handler silently passes.",
                            severity="warning",
                            line=getattr(node, "lineno", 0),
                        )
                    )

        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id in _FORBIDDEN_CALL_NAMES:
                    issues.append(
                        ValidationIssue(
                            code="forbidden_construct",
                            message=f"Call to {fn.id}() is forbidden.",
                            line=getattr(node, "lineno", 0),
                        )
                    )
                if target_bare and fn.id == target_bare:
                    calls_target = True
                if _is_patch_call(fn, patch_names):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and target_bare in arg.value:
                            issues.append(
                                ValidationIssue(
                                    code="patched_target",
                                    message=f"Mock-patching target {target_bare!r} is forbidden.",
                                    line=getattr(node, "lineno", 0),
                                )
                            )
            elif isinstance(fn, ast.Attribute):
                attr = fn.attr
                if target_bare and attr == target_bare:
                    calls_target = True
                if isinstance(fn.value, ast.Name) and fn.value.id in _FDP_ALIASES:
                    if attr not in PYTHON_VALID_FDP_METHODS:
                        issues.append(
                            ValidationIssue(
                                code="invalid_fdp_method",
                                message=f"{fn.value.id}.{attr} is not in PYTHON_VALID_FDP_METHODS.",
                                line=getattr(node, "lineno", 0),
                            )
                        )
                    else:
                        api_calls.append(f"{fn.value.id}.{attr}")
                    if attr.startswith("Consume"):
                        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                            if (
                                isinstance(arg, ast.Attribute)
                                and isinstance(arg.value, ast.Name)
                                and arg.value.id == "sys"
                                and arg.attr == "maxsize"
                            ):
                                issues.append(
                                    ValidationIssue(
                                        code="sys_maxsize_abuse",
                                        message="Passing sys.maxsize to Consume* can hang or OOM.",
                                        line=getattr(node, "lineno", 0),
                                    )
                                )
                if attr in ("ConsumeInt", "ConsumeUInt") and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int) and not isinstance(node.args[0].value, bool) and (node.args[0].value <= 0 or node.args[0].value > 64):
                    issues.append(
                        ValidationIssue(
                            code="fdp_invalid_width",
                            message="ConsumeInt/ConsumeUInt width must be 1..64.",
                            line=getattr(node, "lineno", 0),
                        )
                    )
                if _is_patch_call(fn, patch_names):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and target_bare in arg.value:
                            issues.append(
                                ValidationIssue(
                                    code="patched_target",
                                    message=f"Mock-patching target {target_bare!r} is forbidden.",
                                    line=getattr(node, "lineno", 0),
                                )
                            )

    return sorted(set(api_calls)), calls_target, has_assertions


def validate_python_spec(spec: HarnessSpec) -> StaticAuditReport:
    """Validate a Python/Atheris HarnessSpec using all 11 static anti-cheat rules."""
    issues: list[ValidationIssue] = []

    # Rule 4: forbidden expected errors
    for err in spec.expected_errors:
        if err in FORBIDDEN_EXCEPTIONS:
            issues.append(
                ValidationIssue(
                    code="forbidden_expected_exception",
                    message=f"Expected error {err!r} is too broad or fatal.",
                )
            )

    # Rule 9: valid extra imports
    extra_import_trees: list[ast.AST] = []
    for imp in spec.extra_imports:
        stripped = imp.strip()
        if (
            not stripped.startswith(("import ", "from "))
            and re.fullmatch(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$", stripped)
        ):
            # A bare dotted module identifier is treated as `import <module>`.
            continue
        try:
            imp_tree = ast.parse(stripped)
        except SyntaxError as exc:
            issues.append(
                ValidationIssue(
                    code="invalid_extra_import",
                    message=f"Invalid extra import {imp!r}: {exc.msg}",
                )
            )
            continue
        if len(imp_tree.body) != 1 or not isinstance(imp_tree.body[0], (ast.Import, ast.ImportFrom)):
            issues.append(
                ValidationIssue(
                    code="invalid_extra_import",
                    message=f"Extra import must be a single import statement: {imp!r}",
                )
            )
        else:
            extra_import_trees.append(imp_tree)

    # Rule 2: forbidden substrings
    combined_raw = f"{spec.helper_code}\n{spec.harness_body}"
    for marker in _FORBIDDEN_SUBSTRINGS:
        if marker in combined_raw:
            issues.append(
                ValidationIssue(
                    code="forbidden_construct",
                    message=f"Forbidden construct {marker!r} found in harness code.",
                )
            )

    # Rule 1: syntax parse on helper_code and wrapped TestOneInput
    helper_tree: ast.Module | None = None
    if spec.helper_code.strip():
        try:
            helper_tree = ast.parse(spec.helper_code)
        except SyntaxError as exc:
            issues.append(
                ValidationIssue(
                    code="syntax_error",
                    message=f"helper_code syntax error: {exc.msg}",
                    line=exc.lineno or 0,
                    column=exc.offset or 0,
                )
            )

    wrapped = _wrap_body(spec.harness_body)
    body_tree: ast.Module | None = None
    try:
        body_tree = ast.parse(wrapped)
    except SyntaxError as exc:
        issues.append(
            ValidationIssue(
                code="syntax_error",
                message=f"harness_body syntax error: {exc.msg}",
                line=exc.lineno or 0,
                column=exc.offset or 0,
            )
        )

    target_bare = spec.target_callable.split(".")[-1] if _TARGET_QUAL_RE.match(spec.target_callable) else spec.target_callable
    api_calls: list[str] = []
    calls_target = False
    has_assertions = False

    bare_patch_names = _extract_bare_patch_names(
        [*extra_import_trees, *(t for t in (helper_tree, body_tree) if t is not None)]
    )
    if helper_tree is not None:
        h_api, _, h_asserted = _walk_common_rules(
            helper_tree, target_bare, issues, bare_patch_names=bare_patch_names
        )
        api_calls.extend(h_api)
        has_assertions = has_assertions or h_asserted
    if body_tree is not None:
        b_api, b_called, b_asserted = _walk_common_rules(
            body_tree, target_bare, issues, bare_patch_names=bare_patch_names
        )
        api_calls.extend(b_api)
        calls_target = b_called
        has_assertions = has_assertions or b_asserted

    # Rule 7: target must be called
    if body_tree is not None and not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never invoked.",
            )
        )

    if spec.strategy == "async_coroutine" and "asyncio.run(" in spec.harness_body:
        issues.append(
            ValidationIssue(
                code="async_run_in_harness",
                message="Use a persistent event loop instead of asyncio.run() per input.",
            )
        )

    if spec.strategy == "file_io_sandbox" and "open(" in spec.harness_body and not any(k in spec.harness_body for k in ("TemporaryDirectory", "NamedTemporaryFile", "mkdtemp")):
        issues.append(
            ValidationIssue(
                code="file_io_unsandboxed",
                message="Use tempfile sandbox inside file_io_sandbox strategy.",
                severity="warning",
            )
        )

    # Rule 10: custom mutator signature
    if spec.strategy == "custom_mutator":
        found_mutator = False
        if helper_tree is not None:
            for node in helper_tree.body:
                if (
                    isinstance(node, ast.FunctionDef)
                    and node.name == "CustomMutator"
                    and len(node.args.args) == 3
                ):
                    found_mutator = True
                    break
        if not found_mutator:
            issues.append(
                ValidationIssue(
                    code="missing_custom_mutator",
                    message="strategy='custom_mutator' requires `def CustomMutator(data, max_size, seed)` in helper_code.",
                )
            )

    error_count = sum(1 for iss in issues if iss.severity == "error")
    warning_count = sum(1 for iss in issues if iss.severity == "warning")
    step = StaticCheckStep(
        name="python_anti_cheat",
        status="failed" if error_count else ("warning" if warning_count else "passed"),
        tool_used="builtin-ast",
        issues=issues,
    )
    overall = "HARNESS_DEFECT" if error_count else ("WARNING_ONLY" if warning_count else "CLEAN")
    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status=overall,
        steps=[step],
        api_calls=sorted(set(api_calls)),
        calls_target=calls_target,
        has_assertions=has_assertions,
        error_count=error_count,
        warning_count=warning_count,
    )
